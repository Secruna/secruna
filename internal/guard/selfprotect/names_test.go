// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/policy"
)

// ruleLiteral is a string literal that is a whole qualified id of a built-in or default rule. An id
// ends in a letter or a digit, so a prefix such as "builtin/guard-" is not one.
var ruleLiteral = regexp.MustCompile(`^(builtin|default)/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

// isPrefixCheck reports whether name is a function of package strings whose argument
// "builtin/" tests an id and emits none.
func isPrefixCheck(name string) bool {
	return name == "HasPrefix" || name == "CutPrefix" || name == "TrimPrefix"
}

// lastOperand returns the operand at the right end of a concatenation: what a further "+"
// appends to.
func lastOperand(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.BinaryExpr:
			e = x.Y
		default:
			return e
		}
	}
}

// builtinLiterals returns the string literals of file that are whole built-in rule ids, and
// the literals that start with "builtin/" but are not a whole id, so that the id they build
// cannot be enumerated (a concatenation "builtin/"+x, a constant prefix). A whole id to which
// the source appends something ("builtin/guard-state"+x) is partial too. The bare "builtin/"
// as an argument of a prefix check of package strings is neither.
func builtinLiterals(file *ast.File) (ids, partial []string) {
	checks, extended := map[*ast.BasicLit]bool{}, map[*ast.BasicLit]bool{}

	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if n.Op == token.ADD {
				if lit, ok := lastOperand(n.X).(*ast.BasicLit); ok {
					extended[lit] = true
				}
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && isPrefixCheck(sel.Sel.Name) {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "strings" {
					for _, a := range n.Args {
						if lit, ok := a.(*ast.BasicLit); ok {
							checks[lit] = true
						}
					}
				}
			}
		case *ast.BasicLit:
			s, err := strconv.Unquote(n.Value)
			switch {
			case n.Kind != token.STRING || err != nil || !strings.HasPrefix(s, "builtin/"):
			case ruleLiteral.MatchString(s) && !extended[n]:
				ids = append(ids, s)
			case s != "builtin/" || !checks[n]:
				partial = append(partial, s)
			}
		}

		return true
	})

	return ids, partial
}

// emittedBuiltins returns every built-in rule id the binary can emit: the rules of the
// built-in layer as Builtin builds it (variants included), and every string literal of the
// non-test sources under cmd/, internal/ and pkg/ that is a whole built-in rule id, which is
// how the hook names the rules it decides itself (builtin/policy-stale, builtin/internal-error).
// A literal that starts a built-in id without being one fails the test: the enumeration cannot
// see the id it builds. The catalogue's own file is left out: its keys are no emitted ids, and
// counting them would hide an entry whose rule is gone.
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

	catalogue, skipped := filepath.Join("..", "..", "..", "pkg", "policy", "names.go"), false

	roots := []string{filepath.Join("..", ".."), filepath.Join("..", "..", "..", "pkg"), filepath.Join("..", "..", "..", "cmd")}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}

			if path == catalogue {
				skipped = true

				return nil
			}

			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}

			found, partial := builtinLiterals(file)
			for _, s := range partial {
				t.Errorf("%s: %q builds a built-in rule id the enumeration cannot see", filepath.ToSlash(path), s)
			}

			ids = append(ids, found...)

			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if !skipped {
		t.Fatalf("the catalogue is not at %s: its keys would count as emitted ids", filepath.ToSlash(catalogue))
	}

	slices.Sort(ids)

	return slices.Compact(ids)
}

// TestBuiltinLiteralsFlagsBuiltIds is the sabotage twin of the enumeration: an id built from a
// "builtin/" prefix, or by appending to a whole id, is reported, a whole id is enumerated, and
// a prefix check is neither.
func TestBuiltinLiteralsFlagsBuiltIds(t *testing.T) {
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

	file, err := parser.ParseFile(token.NewFileSet(), "p.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	ids, partial := builtinLiterals(file)
	if want := []string{"builtin/policy-stale", "builtin/internal-error"}; !slices.Equal(ids, want) {
		t.Errorf("ids = %v, want %v", ids, want)
	}

	if want := []string{"builtin/", "builtin/", "builtin/guard-", "builtin/guard-state", "builtin/guard-commands"}; !slices.Equal(partial, want) {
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
// (TestInternalErrorFollowsFailureRule, TestPolicyStale) cover the behaviour stated here.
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
		{"builtin/internal-error", "blocked, unless your policy only observes or allows actions on errors", "", false},
		{"builtin/policy-stale", "actions are blocked until the device has fetched a current policy", "", false},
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
