// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package frameworks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const td = "testdata"

func TestReviewNames(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, author, reviewer, rule string }{
		{"empty reviewer", "Alice", "", RuleNoReviewer},
		{"blank reviewer", "Alice", " \t\u00a0", RuleNoReviewer},
		{"empty author", "", "Bob", "missing-mapping-author"},
		{"blank author", " \t\u00a0", "Bob", "missing-mapping-author"},
		{"same name", "Alice", "Alice", RuleReviewerIsAuthor},
		{"same name with case and padding", " Alice ", "ALICE", RuleReviewerIsAuthor},
		{"same name with inner spaces", "Alice  Bob", "Alice Bob", RuleReviewerIsAuthor},
		{"same name with unicode whitespace", "Alice\u00a0\tBob", "alice bob", RuleReviewerIsAuthor},
		{"distinct names", "Alice", "Bob", ""},
		{"distinct names with padding", " Alice ", " Bob ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "acme-frame"), 0o750); err != nil {
				t.Fatal(err)
			}

			doc := "key: acme-frame\nversion: '2026.1'\nstatus: released\nlicence_note: Only identifiers and own words.\nmapping_author: " +
				strconv.Quote(tc.author) + "\nreviewer:\n  name: " + strconv.Quote(tc.reviewer) + "\n  role: Domain reviewer\n  reviewed_on: '2026-01-03'\n"
			if err := os.WriteFile(filepath.Join(dir, "acme-frame", "2026.1.yaml"), []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}

			got, err := Check(dir, dir, nil)
			if err != nil {
				t.Fatal(err)
			}

			var want []Finding
			if tc.rule != "" {
				want = []Finding{{File: "acme-frame/2026.1.yaml", Rule: tc.rule}}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLifecycleGate runs the gate over the valid tree and the negative-control
// trees; each negative control must fail with the rule that names its defect.
func TestLifecycleGate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, mappings, base string
		want                 []Finding
	}{
		{name: "valid", mappings: "valid/head", base: "valid/base"},
		{name: "released without reviewer", mappings: "no-reviewer", base: "valid/base", want: []Finding{
			{File: "acme-frame/2026.1.yaml", Rule: RuleNoReviewer},
			{File: "acme-frame/2026.1.yaml", Rule: RuleReleasedEdited},
		}},
		{name: "reviewer equals author", mappings: "reviewer-author", base: "reviewer-author", want: []Finding{
			{File: "acme-frame/2026.1.yaml", Rule: RuleReviewerIsAuthor},
		}},
		{name: "no licence note", mappings: "no-licence", base: "no-licence", want: []Finding{
			{File: "acme-frame/2026.1.yaml", Rule: RuleNoLicenceNote},
		}},
		{name: "released file edited", mappings: "edited/head", base: "edited/base", want: []Finding{
			{File: "acme-frame/2026.1.yaml", Rule: RuleReleasedEdited},
		}},
		{name: "released file removed", mappings: "forbidden", base: "valid/base", want: []Finding{
			{File: "acme-frame/2026.1.yaml", Rule: RuleReleasedEdited},
			{File: "acme-frame/2026.2.yaml", Rule: RuleForbiddenWord},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Check(filepath.Join(td, tc.mappings), filepath.Join(td, tc.base), nil)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestNoFrameworkKeyLiteralInCode is the structure rule of the single
// generator: a key of a mapping may not appear as a string literal in Go code.
func TestNoFrameworkKeyLiteralInCode(t *testing.T) {
	t.Parallel()

	head, base := filepath.Join(td, "valid/head"), filepath.Join(td, "valid/base")

	got, err := Check(head, base, []string{filepath.Join(td, "code/clean")})
	if err != nil || len(got) != 0 {
		t.Fatalf("clean code: %v %v, want no finding", got, err)
	}

	got, err = Check(head, base, []string{filepath.Join(td, "code")})
	if err != nil {
		t.Fatal(err)
	}

	want := []Finding{{File: filepath.Join(td, "code/literal/literal.go"), Rule: RuleKeyLiteral}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// TestMainExitCodes checks that a violation exits 1 and names the rule, and
// that a gate without its inputs cannot pass.
func TestMainExitCodes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		args     []string
		want     int
		wantText string
	}{
		{"clean", []string{"-mappings", td + "/valid/head", "-base", td + "/valid/base", "-code", td + "/code/clean"}, 0, "frameworks: 3 files checked"},
		{"violation", []string{"-mappings", td + "/reviewer-author", "-base", td + "/reviewer-author"}, 1, RuleReviewerIsAuthor},
		{"no base", []string{"-mappings", td + "/valid/head"}, 2, "-base"},
		{"missing directory", []string{"-mappings", td + "/absent", "-base", td + "/valid/base"}, 2, "could not run"},
		{"empty mappings", []string{"-mappings", td + "/code/clean", "-base", td + "/valid/base"}, 2, "no mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if got := Main(context.Background(), tc.args, &out, &out); got != tc.want || !strings.Contains(out.String(), tc.wantText) {
				t.Errorf("exit %d, output %q; want %d containing %q", got, out.String(), tc.want, tc.wantText)
			}
		})
	}
}

// TestUnparsableMappingIsAFinding checks that a file the gate cannot read as a
// mapping fails the gate instead of being skipped.
func TestUnparsableMappingIsAFinding(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "acme-frame"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "acme-frame", "2026.1.yaml"), []byte("key: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := Check(dir, dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := []Finding{{File: "acme-frame/2026.1.yaml", Rule: RuleUnparsable}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestReviewerAndLicenceSchema(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(td, "valid/head/acme-frame/2026.1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ old, replacement, rule string }{
		{"  role: Domain reviewer\n", "", RuleNoReviewer},
		{"  reviewed_on: \"2026-01-03\"\n", "", RuleNoReviewer},
		{"2026-01-03", "yesterday", RuleNoReviewer},
		{"The example publisher allows identifiers and own-words titles.", "short", RuleNoLicenceNote},
		{"The example publisher allows identifiers and own-words titles.", strings.Repeat("é", 19), RuleNoLicenceNote},
		{"The example publisher allows identifiers and own-words titles.", strings.Repeat("é", 1001), RuleNoLicenceNote},
	} {
		t.Run(tc.rule+tc.old, func(t *testing.T) {
			dir := t.TempDir()
			writeGateFile(t, dir, "acme-frame/2026.1.yaml", strings.Replace(string(data), tc.old, tc.replacement, 1))
			got, err := Check(dir, dir, nil)
			if err != nil || len(got) != 1 || got[0].Rule != tc.rule {
				t.Fatalf("got %v, %v; want %s", got, err, tc.rule)
			}
		})
	}
}

func writeGateFile(t *testing.T, dir, name, data string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEveryForbiddenWord(t *testing.T) {
	t.Parallel()
	for _, word := range []string{"compliant", "compliance achieved", "conforms", "conformant", "meets", "passes", "passed", "certified", "guaranteed"} {
		t.Run(word, func(t *testing.T) {
			dir := t.TempDir()
			writeGateFile(t, dir, "_claims.yaml", "title: ("+strings.ToUpper(word)+")")
			got, err := Check(dir, dir, nil)
			if err != nil || len(got) != 1 || got[0].Rule != RuleForbiddenWord {
				t.Fatalf("got %v, %v", got, err)
			}
			writeGateFile(t, dir, "_claims.yaml", "title: x"+word+"x")
			got, err = Check(dir, dir, nil)
			if err != nil || len(got) != 0 {
				t.Fatalf("substring matched: %v, %v", got, err)
			}
		})
	}
}

func TestExampleKeysWithoutVendorMappings(t *testing.T) {
	t.Parallel()
	for _, source := range []string{`"ACME-FRAME"`, `"acme-" + ("frame")`} {
		dir, base, code, examples := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
		writeGateFile(t, dir, "_claims.yaml", "claims: {}")
		writeGateFile(t, examples, "example.yaml", "key: acme-frame")
		writeGateFile(t, code, "literal.go", "package p\nvar key = "+source+"\n")
		var out bytes.Buffer
		args := []string{"-mappings", dir, "-base", base, "-code", code, "-keys-from", examples}
		if got := Main(t.Context(), args, &out, &out); got != 1 || !strings.Contains(out.String(), RuleKeyLiteral) {
			t.Fatalf("exit %d: %s", got, &out)
		}
		out.Reset()
		if got := Main(t.Context(), args[:len(args)-2], &out, &out); got != 2 {
			t.Fatalf("no keys: exit %d: %s", got, &out)
		}
	}
}
