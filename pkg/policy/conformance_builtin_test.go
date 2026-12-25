// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// builtinSource holds the text of the built-in layer of the binary as the constant builtinText.
// The rule on imports of pkg/* covers test files too, so the text is read from the source.
const builtinSource = "../../internal/guard/selfprotect/builtin.go"

// binaryBuiltin is the built-in layer of the binary with the device data of the synthetic
// device: stand-ins for the three program lists, and the paths that selfprotect.Builtin sets.
// The variant guard-files-read-state-tree, which that function derives in code, is not in it.
func binaryBuiltin(t *testing.T) *Document {
	t.Helper()

	file, err := parser.ParseFile(gotoken.NewFileSet(), builtinSource, readFile(t, builtinSource), parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	text := ""

	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Names) == 1 && len(spec.Values) == 1 && spec.Names[0].Name == "builtinText" {
			if lit, ok := spec.Values[0].(*ast.BasicLit); ok {
				text, err = strconv.Unquote(lit.Value)
			}
		}

		return true
	})

	if err != nil || text == "" {
		t.Fatalf("%s: no constant builtinText: %v", builtinSource, err)
	}

	text = strings.NewReplacer("{{unguarded.programs}}", "[claude]", "{{unguarded.args}}", `["--bare"]`,
		"{{config.program}}", "secruna-config").Replace(strings.ReplaceAll(text, "\r\n", "\n"))
	if strings.Contains(text, "{{") {
		t.Fatalf("%s: builtinText has a placeholder this test does not know", builtinSource)
	}

	d := doc(t, "builtin", LayerBuiltin, text)

	const home = SyntheticHome + "/.secruna"
	d.Rules[ruleIndex(t, d, "guard-files-read-state")].When.PathGlob = []string{home + "/control/**", home + "/state/grants/**"}
	d.Rules[ruleIndex(t, d, "guard-introspect")].When.PathGlob = []string{home + "/policy.yaml", home + "/events/**"}
	d.Rules[ruleIndex(t, d, "guard-commands-binary")].When.Program = []string{"*/node_modules/@secruna/*"}

	return d
}

func ruleIndex(t *testing.T, d *Document, id string) int {
	t.Helper()

	i := slices.IndexFunc(d.Rules, func(r Rule) bool { return r.ID == id })
	if i < 0 {
		t.Fatalf("no rule builtin/%s", id)
	}

	return i
}

// without returns the layer of the binary without one rule.
func without(t *testing.T, id string) *Document {
	t.Helper()

	d := binaryBuiltin(t)
	i := ruleIndex(t, d, id)
	d.Rules = slices.Delete(d.Rules, i, i+1)

	return d
}

// exampleProblems runs every row of the ten decision tables on the given built-in layer instead
// of the fixture's and returns what differs.
func exampleProblems(t *testing.T, builtin *Document) []string {
	t.Helper()

	cache := docCache{exampleLayer{File: builtinFile, Layer: LayerBuiltin}.key(): builtin}

	var out []string

	for _, v := range slices.Concat(readExampleVectors(t), secretVectors(t)) {
		for _, msg := range checkVector(t, v, cache) {
			out = append(out, v.name()+": "+msg)
		}
	}

	return out
}

// introspectionProblems checks on the given built-in layer that builtin/guard-introspect and
// its command form ask, block in an unattended session, and are not final: a blocked rule of
// the organisation tightens them (guard-runtime §10.2). The decision tables have no such row.
func introspectionProblems(t *testing.T, builtin *Document) []string {
	t.Helper()

	silent := exampleLayer{File: "silent.yaml", Layer: LayerOrg}
	tight := exampleLayer{File: "tight.yaml", Layer: LayerOrg}
	cache := docCache{
		exampleLayer{File: builtinFile, Layer: LayerBuiltin}.key(): builtin,
		silent.key(): doc(t, silent.File, LayerOrg, head+enforce),
		tight.key():  doc(t, tight.File, LayerOrg, head+rules(rule("closed", "{kind: [file_read, shell]}", "blocked"))),
	}

	var out []string

	for rule, a := range map[string]TestAction{
		"builtin/guard-introspect":          {Read: SyntheticHome + "/.secruna/policy.yaml"},
		"builtin/guard-introspect-commands": {Shell: "secruna guard status"},
	} {
		for _, tc := range []struct {
			layer                          exampleLayer
			session, decision, route, rule string
		}{
			{silent, "interactive", "ask", "self", rule},
			{silent, "unattended", "blocked", "", rule},
			{tight, "interactive", "blocked", "", "org/closed"},
		} {
			v := exampleVector{
				Check: "decide", Layers: []exampleLayer{tc.layer}, Why: "guard-runtime §10.2",
				exampleCase: exampleCase{
					Action: a, Session: tc.session, Client: "claude-code", At: "2026-11-24T10:00",
					Decision: tc.decision, Route: tc.route, Rule: tc.rule, Enforced: true,
				},
			}
			for _, msg := range checkVector(t, v, cache) {
				out = append(out, tc.layer.File+" "+tc.session+": "+msg)
			}
		}
	}

	slices.Sort(out)

	return out
}

// TestPolicyExamplesBinaryBuiltin: every row of the ten decision tables gives the same record on
// the rules of the binary's built-in layer as on the reduced fixture of TestPolicyExamples.
func TestPolicyExamplesBinaryBuiltin(t *testing.T) {
	for _, msg := range exampleProblems(t, binaryBuiltin(t)) {
		t.Error(msg)
	}
}

// TestIntrospectionBinaryBuiltin: the introspection rules, which the fixture does not hold.
func TestIntrospectionBinaryBuiltin(t *testing.T) {
	for _, msg := range introspectionProblems(t, binaryBuiltin(t)) {
		t.Error(msg)
	}
}

// TestBinaryBuiltinNegativeControl: a built-in layer that lost a rule the checks reach, or whose
// introspection rule became final, is reported.
func TestBinaryBuiltinNegativeControl(t *testing.T) {
	for _, id := range []string{"guard-files-write", "secrets-read", "secrets-in-args"} {
		if len(exampleProblems(t, without(t, id))) == 0 {
			t.Errorf("the examples pass without builtin/%s", id)
		}
	}

	for _, id := range []string{"guard-introspect", "guard-introspect-commands"} {
		if len(introspectionProblems(t, without(t, id))) == 0 {
			t.Errorf("the introspection cases pass without builtin/%s", id)
		}

		final := binaryBuiltin(t)
		final.Rules[ruleIndex(t, final, id)].Final = true

		if len(introspectionProblems(t, final)) == 0 {
			t.Errorf("the introspection cases pass with a final builtin/%s", id)
		}
	}
}
