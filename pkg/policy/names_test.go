// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// emittedDefaults returns every default rule id that the evaluation can emit, taken from the
// code: one per product default key, the rule of an evaluation without an action or policy,
// and the rule of a tool that the MCP registry of a policy decides.
func emittedDefaults(t *testing.T) []string {
	t.Helper()

	ids := []string{merged(t, org("")).Default(nil, LayerUser, nil).Rule}
	for key := range productDefaults() {
		ids = append(ids, plainDefault(key, DecisionAsk).Rule)
	}

	registryRule := merged(t, org(registry)).Default(call("github", "get_issue", pin), LayerUser, nil).Rule
	if !strings.HasPrefix(registryRule, "default/mcp.github.") {
		t.Fatalf("registry rule %q; want default/mcp.github.<key>", registryRule)
	}

	return append(ids, registryRule)
}

// textGaps returns the emitted ids without an entry in catalogue, and the entries under
// prefix that no emitted id reaches. Both are sorted.
func textGaps(catalogue map[string]RuleText, emitted []string, prefix string) (noEntry, noRule []string) {
	reached := map[string]bool{}

	for _, id := range emitted {
		key := RuleTextKey(id)
		if _, ok := catalogue[key]; !ok {
			noEntry = append(noEntry, id)
		}

		reached[key] = true
	}

	for key := range catalogue {
		if strings.HasPrefix(key, prefix) && !reached[key] {
			noRule = append(noRule, key)
		}
	}

	slices.Sort(noEntry)
	slices.Sort(noRule)

	return slices.Compact(noEntry), noRule
}

// TestEveryDefaultRuleHasText: every default rule the evaluation can emit has a name and a
// description in the catalogue, and every default entry of the catalogue belongs to such a
// rule (FR-4.22).
func TestEveryDefaultRuleHasText(t *testing.T) {
	noEntry, noRule := textGaps(RuleTexts(), emittedDefaults(t), "default/")
	if len(noEntry) > 0 {
		t.Errorf("default rules without a catalogue entry: %v", noEntry)
	}

	if len(noRule) > 0 {
		t.Errorf("catalogue entries that no default rule reaches: %v", noRule)
	}
}

// TestRuleTextGapsAreFound is the sabotage twin of TestEveryDefaultRuleHasText: a catalogue
// without one entry, or with an entry for a rule that does not exist, is reported.
func TestRuleTextGapsAreFound(t *testing.T) {
	emitted := emittedDefaults(t)

	for _, removed := range []string{"default/shell.publish", "default/other", "default/mcp.<server>.<key>"} {
		catalogue := maps.Clone(RuleTexts())
		delete(catalogue, removed)

		if noEntry, _ := textGaps(catalogue, emitted, "default/"); len(noEntry) == 0 {
			t.Errorf("without %s: no gap reported", removed)
		}
	}

	catalogue := maps.Clone(RuleTexts())
	catalogue["default/shell.nothing"] = RuleText{Name: "Not a rule", Description: "No rule emits this."}

	if _, noRule := textGaps(catalogue, emitted, "default/"); !slices.Contains(noRule, "default/shell.nothing") {
		t.Errorf("an entry without a rule is not reported: %v", noRule)
	}
}

// sentenceEnd is the end of a sentence: closing punctuation before a space or the end of the text.
var sentenceEnd = regexp.MustCompile(`[.!?]+(?: |$)`)

// ruleTextFault returns what is wrong with a catalogue entry, or "". A name is two to six words
// without closing punctuation; a description is one or two sentences of at most 400 characters
// and ends with a full stop. Both start with a capital letter and are one line of words with
// single spaces. An abbreviation with a full stop ("e.g. ") counts as the end of a sentence.
func ruleTextFault(text RuleText) string {
	for _, s := range []string{text.Name, text.Description} {
		if first, _ := utf8.DecodeRuneInString(s); !unicode.IsUpper(first) || s != strings.Join(strings.Fields(s), " ") {
			return "not one line that starts with a capital letter and has single spaces"
		}
	}

	if n := len(strings.Fields(text.Name)); n < 2 || n > 6 {
		return fmt.Sprintf("name of %d words; want 2 to 6", n)
	}

	if strings.ContainsAny(text.Name[len(text.Name)-1:], ".!?,;:") {
		return "name with closing punctuation"
	}

	if n := utf8.RuneCountInString(text.Description); n > 400 {
		return fmt.Sprintf("description of %d characters; want at most 400", n)
	}

	if n := len(sentenceEnd.FindAllString(text.Description, -1)); n > 2 || !strings.HasSuffix(text.Description, ".") {
		return fmt.Sprintf("description with %d sentence ends; want 1 or 2 and a full stop at the end", n)
	}

	return ""
}

// TestRuleTextLimits: every entry of the catalogue is short enough for a list row and a card
// and has the form of ruleTextFault (FR-4.22).
func TestRuleTextLimits(t *testing.T) {
	catalogue := RuleTexts()
	if len(catalogue) == 0 {
		t.Fatal("the catalogue is empty")
	}

	for _, key := range slices.Sorted(maps.Keys(catalogue)) {
		if fault := ruleTextFault(catalogue[key]); fault != "" {
			t.Errorf("%s: %s: %+v", key, fault, catalogue[key])
		}
	}
}

// TestRuleTextFaultsAreFound is the sabotage twin of TestRuleTextLimits: a text at a limit
// passes, and a text beyond it or of another form is reported.
func TestRuleTextFaultsAreFound(t *testing.T) {
	const name, description = "Local work", "Commands that build. They stay here."

	long := "A" + strings.Repeat("é", 398) + "."

	for _, good := range []RuleText{{name, description}, {"One two three four five six", long}, {name, "Runs v1.2 of a tool."}} {
		if fault := ruleTextFault(good); fault != "" {
			t.Errorf("%+v: %s; want no fault", good, fault)
		}
	}

	for _, bad := range []RuleText{
		{"", description},
		{"Work", description},
		{"One two three four five six seven", description},
		{"local work", description},
		{"Local  work", description},
		{" Local work", description},
		{"Local work.", description},
		{name, ""},
		{name, "É" + long},
		{name, "No full stop"},
		{name, "A question?"},
		{name, "commands that build."},
		{name, "One. Two. Three."},
		{name, "One! Two? Three."},
		{name, "One.\nTwo."},
	} {
		if ruleTextFault(bad) == "" {
			t.Errorf("%+v: no fault reported", bad)
		}
	}
}

// The tests of the rule keys title and description (policy-language A.3.3, FR-4.22): they
// validate within their limits, the compiled rule carries them, and they change neither the
// compiled form of a policy without them nor any decision.

var updateNames = flag.Bool("update-names", false, "rewrite "+namesGolden) //nolint:gochecknoglobals // test flag

const (
	namesGolden  = "testdata/names/compiled.golden"
	templatesDir = "../../policies"
)

// templateFiles are the three templates whose texts compiled.golden pins. The catalogue's
// add-on protected-branches.yaml came after the golden file and is tested in policies.
func templateFiles() []string {
	return []string{templatesDir + "/baseline.yaml", templatesDir + "/strict.yaml", templatesDir + "/unattended.yaml"}
}

// namedRuleLines is a rule's id followed by the title and the description the catalogue gave it.
var namedRuleLines = regexp.MustCompile(`(?m)^( *)- id: ([a-z0-9-]+)\n *title: .*\n *description: .*\n`)

// unnamedTemplate is a template's text without the title and the description of its rules:
// the text it had before the keys existed, which compiled.golden pins.
func unnamedTemplate(t *testing.T, file string) []byte {
	t.Helper()

	return namedRuleLines.ReplaceAll(readFile(t, file), []byte("$1- id: $2\n"))
}

// textDigests are the digests of the texts of the example documents and of the templates
// (without their rule names), by base name, so that policy_hash is that of the real texts.
func textDigests(t *testing.T) map[string]string {
	t.Helper()

	out := map[string]string{}
	for _, file := range glob(t, examplesDir+"/*.yaml") {
		out[filepath.Base(file)] = Digest(readFile(t, file))
	}

	for _, file := range templateFiles() {
		out[filepath.Base(file)] = Digest(unnamedTemplate(t, file))
	}

	return out
}

// templateInput is a template in the user layer, as policies/templates_test.go validates it.
func templateInput(name string, data []byte) Input {
	return Input{Data: data, File: name, Layer: LayerUser}
}

// templateStack parses a template in the user layer and merges it alone.
func templateStack(t *testing.T, name string, data []byte) *Effective {
	t.Helper()

	doc, err := Parse(data, Options{File: name, Layer: LayerUser})
	if err != nil {
		t.Fatalf("Parse %s: %v", name, err)
	}

	return Merge([]Source{{Doc: doc}}, MergeOptions{RepoTrusted: true})
}

// compileText compiles e with the digests of the document texts.
func compileText(t *testing.T, e *Effective, digests map[string]string) []byte {
	t.Helper()

	opt := CompileOptions{
		Downgrades: BuiltinDowngrades, Engine: Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{},
		InputsDigest: Digest([]byte("inputs")), CompiledAt: "2026-11-23T10:00:00Z", SecrunaVersion: "0.1.0", BundleVersion: 12,
	}
	for _, l := range e.Layers {
		opt.Digests[l.Doc.File] = digests[l.Doc.File]
	}

	c, err := Compile(e, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	return encoded(t, c)
}

// TestNamesKeepCompiledBytes: a policy without title and description compiles to the bytes it
// compiled to before the keys existed. The golden file holds, for the thirteen example
// documents of A.12 and the three templates, the digest of the encoded compiled policy and its
// policy_hash; it was written by the build before the keys, and the templates' texts are
// pinned beside them.
func TestNamesKeepCompiledBytes(t *testing.T) {
	digests := textDigests(t)
	stacks := exampleStacks(t)

	for _, file := range templateFiles() {
		name := filepath.Base(file)
		stacks["template "+name] = templateStack(t, name, unnamedTemplate(t, file))
	}

	if len(stacks) != 17 {
		t.Fatalf("%d stacks, want 13 examples, their union and 3 templates", len(stacks))
	}

	var lines []string

	for _, name := range slices.Sorted(maps.Keys(stacks)) {
		data := compileText(t, stacks[name], digests)

		var head struct {
			PolicyHash string `json:"policy_hash"`
		}
		if err := json.Unmarshal(data, &head); err != nil {
			t.Fatal(err)
		}

		lines = append(lines, fmt.Sprintf("%s\t%s\t%s\n", name, Digest(data), head.PolicyHash))
	}

	for _, file := range templateFiles() {
		lines = append(lines, fmt.Sprintf("text %s\t%s\n", filepath.Base(file), digests[filepath.Base(file)]))
	}

	got := strings.Join(lines, "")
	if *updateNames {
		if err := os.WriteFile(namesGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	equal(t, "compiled bytes and policy hashes", got, string(readFile(t, namesGolden)))
}

// namedRule is a rule with a title and a description.
func namedRule(title, description string) string {
	return rule("push-asks", "{kind: shell, program: git, subcommand: push}", "{ask: {approvers: leads}}",
		"title: "+title, "description: "+description)
}

// compiledRules returns the rules of every layer of an encoded compiled policy as JSON objects.
func compiledRules(t *testing.T, data []byte) []map[string]any {
	t.Helper()

	var doc struct {
		Layers []struct {
			Rules []map[string]any `json:"rules"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	var out []map[string]any
	for _, l := range doc.Layers {
		out = append(out, l.Rules...)
	}

	return out
}

// TestRuleTitleAndDescription: a rule with a title and a description validates, in rules and in
// unattended.rules; the compiled rule carries both and keeps them through Decode and Encode;
// the decision record of an action it decides is the record without them (A.3.3, A.7).
func TestRuleTitleAndDescription(t *testing.T) {
	named := rules(namedRule(`"Push to a protected branch"`, `"Pushing to main goes to the leads."`)) +
		"unattended:\n  rules:\n" + strings.ReplaceAll(rule("no-curl", "{kind: shell, program: curl}", "blocked",
		`title: "Fetch with curl"`, `description: "Unattended sessions do not fetch."`), "  - ", "    - ")
	plain := rules(rule("push-asks", "{kind: shell, program: git, subcommand: push}", "{ask: {approvers: leads}}")) +
		"unattended:\n  rules:\n" + strings.ReplaceAll(rule("no-curl", "{kind: shell, program: curl}", "blocked"), "  - ", "    - ")

	// POL-W022 is about the approver group on a device without enrolment, not about the names.
	r := Validate([]Input{orgInput(named)}, CheckOptions{})
	equal(t, "codes", codesOf(r), []string{CodeNotEnrolled})
	equal(t, "counts", countsOf(r), counts{SchemaOK: true, Warnings: 1, Valid: true})

	data := encoded(t, compileOf(t, merged(t, org(named))))
	got := [][2]any{}

	for _, cr := range compiledRules(t, data) {
		got = append(got, [2]any{cr["title"], cr["description"]})
	}

	equal(t, "title and description of the compiled rules", got, [][2]any{
		{"Push to a protected branch", "Pushing to main goes to the leads."},
		{"Fetch with curl", "Unattended sessions do not fetch."},
	})

	c, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	equal(t, "bytes after decoding and encoding", string(encoded(t, c)), string(data))

	for _, cr := range compiledRules(t, encoded(t, compileOf(t, merged(t, org(plain))))) {
		if _, ok := cr["title"]; ok {
			t.Errorf("a rule without a title compiles with a title member: %v", cr)
		}

		if _, ok := cr["description"]; ok {
			t.Errorf("a rule without a description compiles with a description member: %v", cr)
		}
	}

	withNames, without := decoded(t, merged(t, org(named))), decoded(t, merged(t, org(plain)))

	for _, s := range []Subject{pushMain(), in("unattended", pushMain()), in("unattended", command("outbound", "curl", "https://example.com"))} {
		rec := record(t, withNames.Evaluate(s))
		equal(t, "record", string(rec), string(record(t, without.Evaluate(s))))

		if bytes.Contains(rec, []byte("Push to a protected")) || bytes.Contains(rec, []byte("goes to the leads")) || bytes.Contains(rec, []byte("Fetch with curl")) {
			t.Errorf("the decision record carries a title or a description: %s", rec)
		}
	}
}

// TestRuleTextOf: variants of a built-in rule take the entry of their parent, a registry
// decision takes the registry entry, and a rule of a policy document has no entry.
func TestRuleTextOf(t *testing.T) {
	for id, want := range map[string]string{
		"builtin/guard-commands-login":        "builtin/guard-commands",
		"builtin/guard-commands-binary":       "builtin/guard-commands",
		"builtin/guard-introspect-commands":   "builtin/guard-introspect",
		"builtin/guard-files-read-state-tree": "builtin/guard-files-read-state",
		"default/mcp.github.get_*":            "default/mcp.<server>.<key>",
		"default/mcp.unlisted":                "default/mcp.unlisted",
		"default/shell.publish":               "default/shell.publish",
		"org/push-protected-branch":           "org/push-protected-branch",
	} {
		if got := RuleTextKey(id); got != want {
			t.Errorf("RuleTextKey(%q) = %q; want %q", id, got, want)
		}
	}

	want := RuleText{Name: "Publishing or pushing", Description: "Commands that change something other people share: push commits, publish a package, deploy."}
	if got, ok := RuleTextOf("default/shell.publish"); !ok || got != want {
		t.Errorf("RuleTextOf(default/shell.publish) = %+v, %t; want %+v, true", got, ok, want)
	}

	for _, id := range []string{"org/push-protected-branch", "builtin/", "default/", "", "builtin/guard-commands-login-x"} {
		if text, ok := RuleTextOf(id); ok {
			t.Errorf("RuleTextOf(%q) = %+v; want no entry", id, text)
		}
	}
}

// TestExplainNamesTheRule: the trace prints the name of a default or built-in rule before its
// identifier, on the decided-by and would lines; a rule of a policy document keeps its id alone.
func TestExplainNamesTheRule(t *testing.T) {
	e := explainCases(t)["decision-auto-default"]
	e.Decision.RuleID = "default/shell.publish"
	e.Decision.Would = nil

	if got := e.Text(); !strings.Contains(got, "\ndecided by Publishing or pushing · default/shell.publish\n") {
		t.Errorf("trace does not name default/shell.publish:\n%s", got)
	}

	e.Decision.RuleID = "builtin/guard-commands-login"
	if got := e.Text(); !strings.Contains(got, "\ndecided by Switching Guard off or changing it · builtin/guard-commands-login\n") {
		t.Errorf("trace does not name a variant by its parent:\n%s", got)
	}

	e.Decision.RuleID = "org/protect-secrets"
	if got := e.Text(); !strings.Contains(got, "\ndecided by org/protect-secrets\n") {
		t.Errorf("trace of a policy rule changed:\n%s", got)
	}
}

// TestRuleNameLimits: the limits of A.3.3. Lengths count code points, not bytes; a violation
// is POL-E002 at the key and fails validation with exit code 1; a credential-shaped title or
// description is POL-E044 (the golden pair testdata/lint/E044 holds its message).
func TestRuleNameLimits(t *testing.T) {
	t.Parallel()

	q := func(s string) string { return `"` + s + `"` }
	in := func(key, value string) string {
		return rules(rule("push-asks", "{kind: shell, program: git}", "ask", key+": "+value))
	}
	// block writes the rule in block style, where a value can be a block scalar.
	block := func(key, value string) string {
		return enforce + "rules:\n  - id: push-asks\n    " + key + ": " + value + "\n    when: {kind: shell, program: git}\n    then: ask\n    reason: \"Asks.\"\n"
	}
	unattended := func(key, value string) string {
		return enforce + "unattended:\n  rules:\n" + strings.ReplaceAll(rule("no-curl", "{kind: shell, program: curl}", "blocked", key+": "+value), "  - ", "    - ")
	}

	for _, tc := range []struct {
		name, body, at string // at is the pointer of the POL-E002 message; empty when valid
	}{
		{"title of 80 characters", in("title", q(strings.Repeat("a", 80))), ""},
		{"title of 81 characters", in("title", q(strings.Repeat("a", 81))), "/rules/0/title"},
		{"title of 80 two-byte code points", in("title", q(strings.Repeat("é", 80))), ""},
		{"title of 81 two-byte code points", in("title", q(strings.Repeat("é", 81))), "/rules/0/title"},
		{"title of 80 four-byte code points", in("title", q(strings.Repeat("𝄞", 80))), ""},
		{"empty title", in("title", `""`), "/rules/0/title"},
		{"title with a line feed", in("title", q(`two\nlines`)), "/rules/0/title"},
		{"title with a carriage return", in("title", q(`two\rlines`)), "/rules/0/title"},
		{"title that is a number", in("title", "42"), "/rules/0/title"},
		{"title that is a list", in("title", "[a, b]"), "/rules/0/title"},
		{"description of 400 characters", in("description", q(strings.Repeat("d", 400))), ""},
		{"description of 401 characters", in("description", q(strings.Repeat("d", 401))), "/rules/0/description"},
		{"description of 400 two-byte code points", in("description", q(strings.Repeat("ü", 400))), ""},
		{"empty description", in("description", `""`), "/rules/0/description"},
		{"description with a line feed", in("description", q(`two\nlines`)), "/rules/0/description"},
		{"title in a folded block scalar, final line feed stripped", block("title", ">-\n      Push to a\n      protected branch"), ""},
		{"title in a folded block scalar with its final line feed", block("title", ">\n      Push to a\n      protected branch"), "/rules/0/title"},
		{"title in an empty folded block scalar", block("title", ">"), "/rules/0/title"},
		{"title in an empty stripped block scalar", block("title", ">-\n"), "/rules/0/title"},
		{"title in an empty kept block scalar", block("title", ">+\n\n"), "/rules/0/title"},
		{"title without a value", block("title", ""), "/rules/0/title"},
		{"description in an empty folded block scalar", block("description", ">"), "/rules/0/description"},
		{"description in an empty literal block scalar", block("description", "|-\n"), "/rules/0/description"},
		{"unattended title of 80 characters", unattended("title", q(strings.Repeat("u", 80))), ""},
		{"unattended title of 81 characters", unattended("title", q(strings.Repeat("u", 81))), "/unattended/rules/0/title"},
		{"unattended description of 401 characters", unattended("description", q(strings.Repeat("u", 401))), "/unattended/rules/0/description"},
		{"title on an exception", enforce + "exceptions:\n  - {id: exc-0000aaaa, when: {kind: shell}, then: auto, reason: r, " +
			"granted_at: \"2026-11-23\", expires: \"2026-12-01\", title: \"Not here\"}\n", "/exceptions/0/title"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput(tc.body)}, CheckOptions{Checks: ValidateOptions{Today: "2026-11-23"}})
			if tc.at == "" {
				equal(t, "codes", codesOf(r), []string{})
				equal(t, "exit code", r.ExitCode, 0)

				return
			}

			equal(t, "exit code", r.ExitCode, 1)

			if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool {
				return d.Code == CodeSchema && strings.HasPrefix(d.Message, tc.at+": ")
			}) || slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code != CodeSchema }) {
				t.Errorf("messages %v: want POL-E002 at %s and no other code", r.Diagnostics, tc.at)
			}
		})
	}
}

// refusedInNames are the code points that a title and a description refuse (A.3.3), as
// inclusive ranges: controls, zero-width and direction marks, line and paragraph separators,
// embeddings, overrides, invisible operators, isolates and the byte order mark.
func refusedInNames() [][2]rune {
	return [][2]rune{
		{0x0000, 0x001F}, {0x007F, 0x009F}, {0x061C, 0x061C}, {0x200B, 0x200F}, {0x2028, 0x202E}, {0x2060, 0x2069}, {0xFEFF, 0xFEFF},
	}
}

// nameProblem says how a title or a description of an accepted document breaks A.3.3, or
// returns "". It counts and compares code points itself, so it does not rely on the schema.
func nameProblem(name string, limit int) string {
	if n := utf8.RuneCountInString(name); n > limit {
		return fmt.Sprintf("has %d code points, limit %d", n, limit)
	}

	for _, r := range name {
		if slices.ContainsFunc(refusedInNames(), func(span [2]rune) bool { return span[0] <= r && r <= span[1] }) {
			return fmt.Sprintf("holds U+%04X", r)
		}
	}

	return ""
}

// TestRuleNameCodePoints: a title or a description holding any refused code point is POL-E002
// at the key, and the message does not repeat the value; the code points on both sides of each
// range are accepted. The value is written as a YAML escape, which reaches every code point.
func TestRuleNameCodePoints(t *testing.T) {
	t.Parallel()

	check := func(key string, r rune, refused bool) {
		body := rules(rule("push-asks", "{kind: shell, program: git}", "ask", fmt.Sprintf(`%s: "left\u%04Xright"`, key, r)))
		got := Validate([]Input{orgInput(body)}, CheckOptions{})

		if !refused {
			if !got.Valid || len(got.Diagnostics) != 0 {
				t.Errorf("%s with U+%04X: %v; want valid", key, r, got.Diagnostics)
			}

			return
		}

		want := "/rules/0/" + key + ": value does not have the required form"
		if got.Valid || got.ExitCode != 1 || len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != CodeSchema || got.Diagnostics[0].Message != want {
			t.Errorf("%s with U+%04X: exit %d, %v; want exit 1 and POL-E002 %s", key, r, got.ExitCode, got.Diagnostics, want)
		}
	}

	for _, key := range []string{"title", "description"} {
		for _, span := range refusedInNames() {
			for r := span[0]; r <= span[1]; r++ {
				check(key, r, true)
			}

			if span[0] > 0 {
				check(key, span[0]-1, false)
			}

			check(key, span[1]+1, false)
		}
	}
}

// TestBlankRuleTitles: a title of white space only is within the limits of A.3.3 and is
// accepted; it is empty after trimming, so two of them are not the same title (POL-W024),
// while titles that differ only in case and in the white space around them are. A letter with
// more than two case forms, such as sigma, counts as one letter.
func TestBlankRuleTitles(t *testing.T) {
	t.Parallel()

	two := func(a, b string) string {
		return rules(
			rule("first", "{kind: shell, program: git}", "ask", `title: "`+a+`"`),
			rule("second", "{kind: shell, program: curl}", "ask", `title: "`+b+`"`))
	}

	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"spaces", two(" ", " "), []string{}},
		{"spaces of different kinds", two("  ", `\u00A0\u3000`), []string{}},
		{"the same title with white space around it", two("Push to main", `\u00A0 push TO main `), []string{CodeDuplicateTitle}},
		{"the same title but for a final sigma", two("ΛΟΓΟΣ", "λογος"), []string{CodeDuplicateTitle}},
		{"the same title but for a long s", two("Push to test", "Push to te\u017Ft"), []string{CodeDuplicateTitle}},
		{"the same title but for a dotted capital I", two("Install", "\u0130nstall"), []string{CodeDuplicateTitle}},
		{"titles that differ in ß and ss", two("Straße", "Strasse"), []string{}},
		{"titles that differ in an accent", two("Resume", "Resumé"), []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput(tc.body)}, CheckOptions{})
			equal(t, "codes", codesOf(r), tc.want)
			equal(t, "valid", r.Valid, true)
		})
	}
}

// idLine is the line of a rule's id in a template; group 1 is the indentation of the dash.
var idLine = regexp.MustCompile(`(?m)^( *)- id: ([a-z0-9-]+)\n`)

// withTemplateNames adds a title and a description after the id of every rule of a template.
func withTemplateNames(data []byte) ([]byte, int) {
	n := len(idLine.FindAll(data, -1))

	return idLine.ReplaceAll(data, []byte("$1- id: $2\n$1  title: \"Name of $2\"\n$1  description: \"Why $2 exists.\"\n")), n
}

// TestTemplatesValidateWithNames: the three templates validate as they are shipped, with their
// catalogue names; without those names they validate too, and with a generated title and
// description on each of their twenty rules they validate with the same messages and the
// same embedded test results as the shipped text (A.3.3).
func TestTemplatesValidateWithNames(t *testing.T) {
	builtin := doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile)))
	total := 0

	for _, file := range templateFiles() {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			shipped := Validate([]Input{templateInput(name, readFile(t, file))}, CheckOptions{Builtin: builtin})
			if !shipped.Valid || shipped.Errors != 0 || shipped.ExitCode != 0 || shipped.TestsFailed != 0 {
				t.Fatalf("the shipped template does not validate: %v", shipped.Diagnostics)
			}

			data := unnamedTemplate(t, file)
			plain := Validate([]Input{templateInput(name, data)}, CheckOptions{Builtin: builtin})

			equal(t, "counts without names", countsOf(plain), countsOf(shipped))
			equal(t, "codes without names", codesOf(plain), codesOf(shipped))

			named, n := withTemplateNames(data)
			total += n
			got := Validate([]Input{templateInput(name, named)}, CheckOptions{Builtin: builtin})

			equal(t, "counts with names", countsOf(got), countsOf(shipped))
			equal(t, "codes with names", codesOf(got), codesOf(shipped))
		})
	}

	equal(t, "rules named", total, 21)
}

// TestTemplateFilesAreKnown: every policy file of the policies directory is one of the three
// templates that compiled.golden pins or the add-on that the policies package tests, so a new
// policy file there cannot stay outside both.
func TestTemplateFilesAreKnown(t *testing.T) {
	want := append(templateFiles(), templatesDir+"/protected-branches.yaml")
	slices.Sort(want)
	equal(t, "policy files", glob(t, templatesDir+"/*.yaml"), want)
}

// nameTexts are titles and descriptions the property draws from: decision words, ids, empty
// looking and non-ASCII texts, so that no content of a name can steer a decision.
func nameTexts() []string {
	return []string{
		"Push to a protected branch", "blocked", "auto", "ask", "r0", "default/shell.publish", "builtin/secrets-read",
		"Ünïcödé näme ✓", " ", strings.Repeat("x", 80), "rule r1 decides",
	}
}

// withRuleNames sets a drawn title and description, or none, on every rule of every layer of
// an encoded compiled policy and returns the new text and the number of rules that got one.
func withRuleNames(t *testing.T, g *drawer, data []byte) ([]byte, int) {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}

	n := 0

	for _, l := range doc["layers"].([]any) {
		for _, r := range l.(map[string]any)["rules"].([]any) {
			rule := r.(map[string]any)
			if g.chance(80) {
				rule["title"], n = pick(g, nameTexts()...), n+1
			}

			if g.chance(60) {
				rule["description"] = pick(g, nameTexts()...)
			}
		}
	}

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return out, n
}

// decideCompiled decodes an encoded compiled policy as the hook does and decides s.
func decideCompiled(t *testing.T, data []byte, s Subject) []byte {
	t.Helper()

	c, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if err := c.Bind(testDevice(t)); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	return jcs(t, c.Evaluate(s))
}

// TestRuleNamesNeverChangeADecision: property (A.3.3, A.14). For generated policies and
// actions, adding a title and a description to the rules of the compiled policy, and then
// changing them, never changes the decision record, byte for byte. At least half of the cases
// must name a rule, or the property proves nothing.
func TestRuleNamesNeverChangeADecision(t *testing.T) {
	n, cases := checks(t), 0

	for i := range n {
		g := newGen(i)
		p, s := genPolicyOf(g), genSubject(g)
		base := encoded(t, compileOf(t, Merge(p.sources(), MergeOptions{RepoTrusted: true})))
		want := decideCompiled(t, base, s)
		named := 0

		for range 2 { // add names, then change them
			text, k := withRuleNames(t, g, base)
			named += k

			if got := decideCompiled(t, text, s); !bytes.Equal(got, want) {
				t.Fatalf("check %d: a title or a description changed the decision\nsubject: %s\npolicy:\n%s\nwith names: %s\nwant:       %s",
					i, describeSubject(s), p, got, want)
			}
		}

		if named > 0 {
			cases++
		}
	}

	t.Logf("%d of %d cases named at least one rule", cases, n)

	if cases*2 < n {
		t.Errorf("only %d of %d cases named a rule; want at least half", cases, n)
	}
}

// namedSources are the documents of p with a drawn title and description, or none, on every
// rule and every unattended rule, and the number of rules that got one.
func namedSources(g *drawer, p genPolicy) ([]Source, int) {
	n := 0
	name := func(list []Rule) []Rule {
		list = slices.Clone(list)

		for i := range list {
			if g.chance(80) {
				list[i].Title, n = pick(g, nameTexts()...), n+1
			}

			if g.chance(60) {
				list[i].Description = pick(g, nameTexts()...)
			}
		}

		return list
	}

	out := p.sources()
	for _, src := range out {
		src.Doc.Rules = name(src.Doc.Rules)

		if src.Doc.Unattended != nil {
			u := *src.Doc.Unattended
			u.Rules = name(u.Rules)
			src.Doc.Unattended = &u
		}
	}

	return out, n
}

// TestRuleNamesNeverChangeASourceDecision: the property of TestRuleNamesNeverChangeADecision
// for documents that are merged and evaluated without the compiled form, as the embedded tests
// of a policy document are.
func TestRuleNamesNeverChangeASourceDecision(t *testing.T) {
	n, cases := checks(t), 0

	for i := range n {
		g := newGen(i)
		p, s := genPolicyOf(g), genSubject(g)
		want := jcs(t, evaluate(t, p.sources(), s))
		named := 0

		for range 2 { // add names, then change them
			docs, k := namedSources(g, p)
			named += k

			if got := jcs(t, evaluate(t, docs, s)); !bytes.Equal(got, want) {
				t.Fatalf("check %d: a title or a description changed the decision\nsubject: %s\npolicy:\n%s\nwith names: %s\nwant:       %s",
					i, describeSubject(s), p, got, want)
			}
		}

		if named > 0 {
			cases++
		}
	}

	t.Logf("%d of %d cases named at least one rule", cases, n)

	if cases*2 < n {
		t.Errorf("only %d of %d cases named a rule; want at least half", cases, n)
	}
}
