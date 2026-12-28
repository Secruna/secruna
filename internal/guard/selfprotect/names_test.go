// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/policy"
)

// builtinID is a whole qualified id of a built-in rule.
var builtinID = regexp.MustCompile(`^builtin/[a-z0-9]+(-[a-z0-9]+)*$`)

// foldText returns the value of a string literal or of a concatenation of string literals.
func foldText(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.ParenExpr:
		return foldText(e.X)
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}

		s, err := strconv.Unquote(e.Value)

		return s, err == nil
	case *ast.BinaryExpr:
		x, okX := foldText(e.X)
		y, okY := foldText(e.Y)

		return x + y, okX && okY && e.Op == token.ADD
	}

	return "", false
}

// testsPrefix reports whether call only compares a text with the qualifier of the built-in
// rules (strings.HasPrefix, CutPrefix or TrimPrefix with "builtin/"), which emits no id.
func testsPrefix(call *ast.CallExpr) bool {
	f, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 2 || !slices.Contains([]string{"HasPrefix", "CutPrefix", "TrimPrefix"}, f.Sel.Name) {
		return false
	}

	pkg, ok := f.X.(*ast.Ident)
	prefix, folded := foldText(call.Args[1])

	return ok && pkg.Name == "strings" && folded && prefix == "builtin/"
}

// markRightEnd adds to set every expression that ends where e ends: what a further "+" appends to.
func markRightEnd(set map[ast.Node]bool, e ast.Expr) {
	for {
		set[e] = true

		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.BinaryExpr:
			e = x.Y
		default:
			return
		}
	}
}

// writtenBuiltins returns the built-in rule ids that the Go source src writes as constant
// text, and as unread the other texts that begin with the qualifier: a part of an id that is
// completed when the program runs, which this enumeration cannot name. A whole id to which the
// source appends something ("builtin/guard-state"+x) is unread too. The operands of a longer
// text ("rule "+"builtin/guard-state") are read one by one.
func writtenBuiltins(name string, src []byte) (ids, unread []string, err error) {
	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, err
	}

	compared, extended := map[ast.Node]bool{}, map[ast.Node]bool{}

	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && testsPrefix(call) {
			compared[call.Args[1]] = true
		}

		e, ok := n.(ast.Expr)
		if !ok || compared[n] {
			return !compared[n]
		}

		s, ok := foldText(e)

		switch {
		case ok && builtinID.MatchString(s) && !extended[n]:
			ids = append(ids, s)

			return false
		case ok && strings.HasPrefix(s, "builtin/"):
			unread = append(unread, fmt.Sprintf("%s: %q", fset.Position(e.Pos()), s))

			return false
		}

		if sum, ok := n.(*ast.BinaryExpr); ok && sum.Op == token.ADD {
			markRightEnd(extended, sum.X)
		}

		return true
	})

	return ids, unread, nil
}

// TestWrittenBuiltins: the enumeration reads an id written as a literal, as a constant or as a
// concatenation of literals, reports a part of an id that is completed when the program runs,
// and ignores a comparison with the qualifier and a sentence that mentions a rule.
func TestWrittenBuiltins(t *testing.T) {
	for _, tc := range []struct {
		name, code  string
		ids, unread []string
	}{
		{"literal", `var id = "builtin/guard-state"`, []string{"builtin/guard-state"}, nil},
		{"constant", `const id = "builtin/policy-stale"`, []string{"builtin/policy-stale"}, nil},
		{"joined literals", `var id = "builtin/" + ("guard" + "-state")`, []string{"builtin/guard-state"}, nil},
		{"joined qualifier", `func f(x string) string { return "builtin" + "/" + x }`, nil, []string{"builtin/"}},
		{"joined with a value", `func f(x string) string { return "builtin/" + x }`, nil, []string{"builtin/"}},
		{"joined inside the id", `func f(x string) string { return "builtin/guard-" + x }`, nil, []string{"builtin/guard-"}},
		{"joined after the id", `func f(x string) string { return "builtin/guard-state" + x }`, nil, []string{"builtin/guard-state"}},
		{"joined after a joined id", `func f(x string) string { return ("builtin/" + "guard-state") + x }`, nil, []string{"builtin/guard-state"}},
		{"joined after a value and the id", `func f(x string) string { return x + "builtin/guard-state" + x }`, nil, []string{"builtin/guard-state"}},
		{"joined at the end of a text", `var s = "rule " + "builtin/guard-state"`, []string{"builtin/guard-state"}, nil},
		{"prefix constant", `const prefix = "builtin/"`, nil, []string{"builtin/"}},
		{"format", `func f(x string) string { return fmt.Sprintf("builtin/%s", x) }`, nil, []string{"builtin/%s"}},
		{"value in a comparison", `func f(x string) bool { return strings.HasPrefix("builtin/"+x, "builtin/") }`, nil, []string{"builtin/"}},
		{"comparison", `func f(x string) bool { return strings.HasPrefix(x, "builtin/") }`, nil, nil},
		{"sentence", `var s = "blocked by rule builtin/guard-state."`, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, unread, err := writtenBuiltins("x.go", []byte("package x\n\n"+tc.code+"\n"))
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(ids, tc.ids) {
				t.Errorf("ids %q, want %q", ids, tc.ids)
			}

			if !slices.EqualFunc(unread, tc.unread, func(got, want string) bool { return strings.HasSuffix(got, ": "+strconv.Quote(want)) }) {
				t.Errorf("unread %q, want %q", unread, tc.unread)
			}
		})
	}

	if _, _, err := writtenBuiltins("x.go", []byte("not Go")); err == nil {
		t.Error("a source that does not parse is accepted")
	}
}

// emittedBuiltins returns every built-in rule id the binary can emit: the rules of the
// built-in layer as Builtin builds it (variants included), and every id that the non-test
// sources under cmd/, internal/ and pkg/ write, which is how the hook names the rules it
// decides itself (builtin/policy-stale, builtin/internal-error). The catalogue's own file is
// left out, because an entry must not count as the rule it describes. A text that may be a
// part of an id fails the test.
func emittedBuiltins(t *testing.T) []string {
	t.Helper()

	doc, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}

	ids := make([]string, 0, len(doc.Rules))
	for _, r := range doc.Rules {
		ids = append(ids, "builtin/"+r.ID)
	}

	module, err := os.OpenRoot("../../..")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = module.Close() }()

	const catalogue = "pkg/policy/names.go"

	sources, skipped := module.FS(), false

	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := fs.WalkDir(sources, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}

			if path == catalogue {
				skipped = true

				return nil
			}

			src, err := fs.ReadFile(sources, path)
			if err != nil {
				return err
			}

			written, unread, err := writtenBuiltins(path, src)
			if err != nil {
				return err
			}

			ids = append(ids, written...)

			for _, u := range unread {
				t.Errorf("%s: write a built-in rule id as one constant text, so that its name can be checked", u)
			}

			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if !skipped {
		t.Fatalf("the catalogue is not at %s: its keys would count as emitted ids", catalogue)
	}

	slices.Sort(ids)

	return slices.Compact(ids)
}

// TestWrittenBuiltinsFlagsBuiltIds is the sabotage twin of the enumeration: an id built from a
// "builtin/" prefix, or by appending to a whole id, is reported, a whole id is enumerated, and
// a prefix check is neither.
func TestWrittenBuiltinsFlagsBuiltIds(t *testing.T) {
	const src = `package p

import "strings"

const prefix = "builtin/"

func f(x string) (string, string, bool) {
	return "builtin/" + x, "builtin/guard-" + x, strings.HasPrefix(x, "builtin/") && x != "builtin/policy-stale"
}

func g(x string) (string, string, string) {
	return "builtin/guard-state" + x, "rule " + "builtin/guard-commands" + "-" + x, "rule " + "builtin/internal-error"
}
`

	ids, partial, err := writtenBuiltins("p.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"builtin/policy-stale", "builtin/internal-error"}; !slices.Equal(ids, want) {
		t.Errorf("ids = %v, want %v", ids, want)
	}

	if want := []string{"builtin/", "builtin/", "builtin/guard-", "builtin/guard-state", "builtin/guard-commands"}; !slices.EqualFunc(partial, want, func(got, want string) bool { return strings.HasSuffix(got, ": "+strconv.Quote(want)) }) {
		t.Errorf("partial = %q, want %q", partial, want)
	}
}

// builtinTextGaps returns the emitted ids without an entry in catalogue, and the built-in
// entries of catalogue that no emitted id reaches.
func builtinTextGaps(catalogue map[string]policy.RuleText, emitted []string) (noEntry, noRule []string) {
	reached := map[string]bool{}

	for _, id := range emitted {
		key := policy.RuleTextKey(id)
		if _, ok := catalogue[key]; !ok {
			noEntry = append(noEntry, id)
		}

		reached[key] = true
	}

	for _, key := range slices.Sorted(maps.Keys(catalogue)) {
		if strings.HasPrefix(key, "builtin/") && !reached[key] {
			noRule = append(noRule, key)
		}
	}

	return noEntry, noRule
}

// TestEveryBuiltinRuleHasText: every built-in rule the binary can emit has a name and a
// description in the catalogue of pkg/policy, a variant through its parent, and every
// built-in entry of the catalogue belongs to such a rule (FR-4.22).
func TestEveryBuiltinRuleHasText(t *testing.T) {
	emitted := emittedBuiltins(t)
	for _, want := range []string{"builtin/guard-files-read-state-tree", "builtin/policy-stale", "builtin/internal-error", "builtin/secrets-in-args"} {
		if !slices.Contains(emitted, want) {
			t.Fatalf("enumeration misses %s: %v", want, emitted)
		}
	}

	noEntry, noRule := builtinTextGaps(policy.RuleTexts(), emitted)
	if len(noEntry) > 0 {
		t.Errorf("built-in rules without a catalogue entry: %v", noEntry)
	}

	if len(noRule) > 0 {
		t.Errorf("catalogue entries that no built-in rule reaches: %v", noRule)
	}
}

// TestRuleTextStatesTheDecision: a description that says what Guard does agrees with the rule it
// describes. The two rules outside the built-in layer are decided by the hook, whose own tests
// (TestInternalErrorDescription, TestPolicyStaleDescription) cover the behaviour stated here.
func TestRuleTextStatesTheDecision(t *testing.T) {
	doc, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		id, says string
		decision policy.Decision // empty: decided by the hook
		final    bool
	}{
		{"builtin/guard-unresolved-operand", "Guard blocks it", policy.DecisionBlocked, true},
		{"builtin/guard-introspect", "an unattended agent is refused", policy.DecisionAsk, false},
		{"builtin/secrets-in-args", "The developer confirms", policy.DecisionAsk, false},
		{"builtin/guard-commands", "A person does these, not an agent", policy.DecisionBlocked, true},
		{"builtin/internal-error", "blocks the action, unless your policy only observes or lets a developer's session go on after an error", "", false},
		{"builtin/policy-stale", "Guard blocks it until the device has fetched the current policy", "", false},
	} {
		if text, _ := policy.RuleTextOf(tc.id); !strings.Contains(text.Description, tc.says) {
			t.Errorf("%s: the description %q does not say %q", tc.id, text.Description, tc.says)
		}

		i := slices.IndexFunc(doc.Rules, func(r policy.Rule) bool { return "builtin/"+r.ID == tc.id })
		if (i < 0) != (tc.decision == "") {
			t.Errorf("%s: in the built-in layer: %t", tc.id, i >= 0)
		} else if i >= 0 && (doc.Rules[i].Then.Decision != tc.decision || doc.Rules[i].Final != tc.final) {
			t.Errorf("%s: decision %s, final %t; want %s, %t", tc.id, doc.Rules[i].Then.Decision, doc.Rules[i].Final, tc.decision, tc.final)
		}
	}
}

// TestBuiltinTextGapsAreFound is the sabotage twin of TestEveryBuiltinRuleHasText: removing
// any built-in entry, or adding one for a rule that does not exist, is reported.
func TestBuiltinTextGapsAreFound(t *testing.T) {
	emitted := emittedBuiltins(t)
	full := policy.RuleTexts()
	if !slices.ContainsFunc(slices.Collect(maps.Keys(full)), func(k string) bool { return strings.HasPrefix(k, "builtin/") }) {
		t.Fatal("the catalogue has no built-in entry to remove")
	}

	for _, removed := range slices.Sorted(maps.Keys(full)) {
		if !strings.HasPrefix(removed, "builtin/") {
			continue
		}

		catalogue := maps.Clone(full)
		delete(catalogue, removed)

		if noEntry, _ := builtinTextGaps(catalogue, emitted); len(noEntry) == 0 {
			t.Errorf("without %s: no gap reported", removed)
		}
	}

	catalogue := maps.Clone(full)
	catalogue["builtin/guard-nothing"] = policy.RuleText{Name: "Not a rule", Description: "No rule emits this."}

	if _, noRule := builtinTextGaps(catalogue, emitted); !slices.Contains(noRule, "builtin/guard-nothing") {
		t.Errorf("an entry without a rule is not reported: %v", noRule)
	}
}

// TestBuiltinDescriptionsMatchDecisions: what a description says that Guard does is what the
// built-in layer decides. A changed sentence or a changed decision fails here.
func TestBuiltinDescriptionsMatchDecisions(t *testing.T) {
	t.Parallel()

	const (
		refused    = "A developer may want that; an unattended agent is refused."
		unresolved = "Guard blocks it because the target might be its own files."
		ownFiles   = "A command that names a path inside Guard's own files and is not known to only read them."
		secrets    = "Reading or changing files that hold credentials"
	)

	ev := newEvaluator(t)

	for _, tc := range []struct{ rule, says, session, command, want string }{
		{"builtin/guard-introspect", refused, "interactive", "cat ~/.secruna/policy.yaml", "ask"},
		{"builtin/guard-introspect", refused, "unattended", "cat ~/.secruna/policy.yaml", "blocked"},
		{"builtin/guard-introspect", refused, "unattended", "secruna guard log", "blocked"},
		{"builtin/guard-unresolved-operand", unresolved, "interactive", `cp /tmp/p "$X/policy.yaml"`, "blocked"},
		{"builtin/guard-unresolved-operand", unresolved, "unattended", `cp /tmp/p "$X/policy.yaml"`, "blocked"},
		{"builtin/guard-state", ownFiles, "interactive", "cp ~/.secruna/policy.yaml /tmp/p", "blocked"},
		// A path to credentials alone is a matter of secrets-read, not of guard-state.
		{"builtin/secrets-read", secrets, "interactive", "cp ~/.aws/credentials /tmp/p", "blocked"},
		{"builtin/secrets-read", secrets, "interactive", "cat ~/.aws/credentials", "blocked"},
		{"builtin/secrets-read", secrets, "interactive", "echo x > ~/.aws/credentials", "blocked"},
	} {
		if text, ok := policy.RuleTextOf(tc.rule); !ok || !strings.Contains(text.Description, tc.says) {
			t.Errorf("%s: the description %q does not say %q", tc.rule, text.Description, tc.says)
		}

		d, _ := ev.shell(t, "linux", "posix", tc.session, tc.command)
		if d.Decision != tc.want || policy.RuleTextKey(d.RuleID) != tc.rule {
			t.Errorf("%s, %s: %s by %s, want %s by %s", tc.command, tc.session, d.Decision, d.RuleID, tc.want, tc.rule)
		}
	}
}
