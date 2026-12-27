// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestReadExpectedStrict: an expected.json that would assert nothing is
// refused: null is no empty array, and an expected finding names its rule.
func TestReadExpectedStrict(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, data, want string }{
		{"empty array", "[]\n", ""},
		{"finding", `[{"rule_id":"SCN-501"}]`, ""},
		{"null", "null\n", "not a JSON array"},
		{"object", "{}", "not a JSON array"},
		{"trailing data", "[] []", "not a JSON array"},
		{"empty finding", `[{"rule_id":"SCN-501"},{}]`, "finding 2 names no rule_id"},
		{"empty rule id", `[{"rule_id":""}]`, "finding 1 names no rule_id"},
		{"rule id of another type", `[{"rule_id":501}]`, "finding 1 names no rule_id"},
		{"scalar finding", `["SCN-501"]`, "finding 1 names no rule_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "expected.json"), []byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			_, err := readExpected(dir)
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("readExpected = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestCaseConfigOneDocument: the decoder reads one YAML document, so the keys
// of a second one would be dropped silently; it is refused instead.
func TestCaseConfigOneDocument(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, data, want string }{
		{"empty", "", ""},
		{"comment", "# no key\n", ""},
		{"one document", "---\nscope: repo\n", ""},
		{"two documents", "scope: repo\n---\nos: windows\n", "more than one YAML document"},
		{"malformed second document", "scope: repo\n---\n{\n", "more than one YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "case.yaml"), []byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			_, err := readCaseConfig(dir)
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("readCaseConfig = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestWalkUnproducedKind: a discovery row naming a node kind that the harness
// has no producer for is refused, because a rule over that kind would see no
// node of the file and pass. TestWalkConflictingRows walks every row of the
// table, so a new kind there fails until the harness produces it.
func TestWalkUnproducedKind(t *testing.T) {
	t.Parallel()
	p := ".mcp.json"
	row := discover.Row{
		Client: "claude-code", Scope: discover.FindingProject, Base: discover.BaseRepo,
		Path: discover.PerOS{Darwin: p, Linux: p, Windows: p}, Format: "json", Nodes: []string{parse.KindFile, "new_kind"},
	}
	_, err := walk(t.Context(), t.TempDir(), nil, []discover.Row{row}, "")
	if err == nil || !strings.Contains(err.Error(), "new_kind") {
		t.Errorf("walk = %v, want a refusal naming the kind", err)
	}
}

// TestWalkIncomplete: a walk that a limit stopped has not read every file of
// the case, so its result is an error and not a shorter list of files.
func TestWalkIncomplete(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	deep := filepath.Join(root, filepath.FromSlash(strings.Repeat("d/", discover.MaxWalkDepth+1)))
	if err := os.MkdirAll(deep, 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := walk(t.Context(), root, nil, userRows("linux", false), "~/")
	if err == nil || !strings.Contains(err.Error(), discover.IncompleteWalkLimit) {
		t.Errorf("walk = %v, want an error naming the walk limit", err)
	}
}

// TestCheckLoaded: a built-in rule has a plan that passed the load-time
// checks; no rule, a rule that is not built in and a changed one do not.
func TestCheckLoaded(t *testing.T) {
	t.Parallel()
	_, r := builtinSet(t)
	if err := CheckLoaded(r); err != nil {
		t.Errorf("CheckLoaded of a built-in rule = %v", err)
	}
	unknown, changed := *r, *r
	unknown.ID = "SCN-999"
	changed.Title += " (changed)"
	for name, bad := range map[string]*rules.Rule{"nil": nil, "unknown": &unknown, "changed": &changed} {
		if err := CheckLoaded(bad); err == nil {
			t.Errorf("CheckLoaded of the %s rule = nil", name)
		}
	}
}

// damaged returns s with one to four random edits: a byte replaced, a few
// bytes removed, a template marker inserted, or a tail of s repeated.
func damaged(rng *rand.Rand, s string) []byte {
	const noise = "\x00\x1f\xff\xc3 \t\n{}[]:,\"'\\&*!%@-#a0"
	b := []byte(s)
	for range 1 + rng.IntN(4) {
		if len(b) == 0 {
			return b
		}
		i := rng.IntN(len(b))
		rest := string(b[i:])
		switch rng.IntN(4) {
		case 0:
			b[i] = noise[rng.IntN(len(noise))]
		case 1:
			b = append(b[:i], rest[min(1+rng.IntN(5), len(rest)):]...)
		case 2:
			b = append(b[:i], templateMarker+rest...)
		case 3:
			b = append(b[:i], s[rng.IntN(len(s)):]+rest...)
		}
	}
	return b
}

// TestDamagedInputs feeds the readers of the fixture inputs with documents
// damaged by a fixed pseudo-random sequence: they never panic, an accepted
// text holds every reported value and no template, a refusal returns nothing,
// and an error of case.yaml names the file.
func TestDamagedInputs(t *testing.T) {
	t.Parallel()
	const (
		text     = "k: {{secret:github_pat:1}}\np: {{secret:npm_token:12}}\n"
		config   = "scope: all\nos: windows\nenv: {CI: 'true'}\nflags: [detect_versions]\nexpected_not_assessed: ['SCN-501: x']\n"
		expected = `[{"rule_id":"SCN-501","$absent":["x"],"location":{"path":".mcp.json","start_line":3},"evidence":{"a":[1,null]}}]`
	)
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed sequence of test inputs, no secret
	accepted, compared, configs := 0, 0, 0
	for range 2000 {
		in := damaged(rng, text)
		out, values, err := Expand(in, "seed")
		switch {
		case err != nil && (out != nil || values != nil):
			t.Fatalf("Expand(%q) returns an error and a result", in)
		case err == nil:
			accepted++
			if bytes.Contains(out, []byte(templateMarker)) {
				t.Fatalf("Expand(%q) left a template", in)
			}
			for _, v := range values {
				if !bytes.Contains(out, []byte(v)) {
					t.Fatalf("Expand(%q) reports a value that the text does not hold", in)
				}
			}
		}
		var doc any
		if data := damaged(rng, expected); json.Unmarshal(data, &doc) == nil {
			compared++
			// A list that $absent names is an assertion, so only a document
			// without it equals itself.
			if err := subset(doc, doc, "f"); err != nil && !bytes.Contains(data, []byte(absentKey)) {
				t.Fatalf("%s differs from itself: %v", data, err)
			}
		}
	}
	dir := t.TempDir()
	for range 300 {
		if err := writeFile(filepath.Join(dir, "case.yaml"), damaged(rng, config)); err != nil {
			t.Fatal(err)
		}
		_, err := readCaseConfig(dir)
		if err == nil {
			configs++
		} else if !strings.HasPrefix(err.Error(), "case.yaml: ") {
			t.Fatalf("the error does not name the file: %v", err)
		}
	}
	if accepted == 0 || compared == 0 || configs == 0 {
		t.Errorf("accepted %d texts, %d findings, %d configurations: an accepted path is not tested", accepted, compared, configs)
	}
}
