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

// ruleLiteral is a string literal that is a whole qualified id of a built-in or default rule.
var ruleLiteral = regexp.MustCompile(`^(builtin|default)/[a-z0-9][a-z0-9._-]*$`)

// emittedBuiltins returns every built-in rule id the binary can emit: the rules of the
// built-in layer as Builtin builds it (variants included), and every string literal of the
// non-test sources under internal/ and pkg/ that is a whole built-in rule id, which is how the
// hook names the rules it decides itself (builtin/policy-stale, builtin/internal-error).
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

	for _, root := range []string{filepath.Join("..", ".."), filepath.Join("..", "..", "..", "pkg")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}

			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}

			ast.Inspect(file, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, err := strconv.Unquote(lit.Value); err == nil && ruleLiteral.MatchString(s) && strings.HasPrefix(s, "builtin/") {
						ids = append(ids, s)
					}
				}

				return true
			})

			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	slices.Sort(ids)

	return slices.Compact(ids)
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
