// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

func TestSplitRow(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		line string
		want []string
	}{
		{"| a | b |", []string{"a", "b"}},
		{"| a | b |\r", []string{"a", "b"}},
		{"| a | b", []string{"a", "b"}},
		{"| a || b |", []string{"a", "", "b"}},
		{`| a \| b | c |`, []string{"a | b", "c"}},
		{`| a | b \|`, []string{"a", "b |"}},
		{`| a \n b | c |`, []string{`a \n b`, "c"}},
		{"no row", nil},
		{"", nil},
	} {
		if diff := cmp.Diff(tc.want, splitRow(tc.line)); diff != "" {
			t.Errorf("splitRow(%q) (-want +got):\n%s", tc.line, diff)
		}
	}
}

// TestEscapedPipeInARegisterCell: "\|" is how a Markdown table cell holds a
// pipe. The registered sentence is compared with the pipe it renders, in a
// paragraph and in a table; a bare pipe still ends the cell.
func TestEscapedPipeInARegisterCell(t *testing.T) {
	t.Parallel()

	const marked = " <!-- claim: CLM-acme-no-host -->"

	registered := registerHead + strings.Replace(goodRow, "`acme` contacts", "`acme a\\|b` contacts", 1)

	for name, readme := range map[string]string{
		"paragraph": "`acme a|b` contacts no host." + marked + "\n",
		"table":     "| Command | Hosts |\n|---|---|\n| x | `acme a\\|b` contacts no host." + marked + " |\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			expect(t, with(with(base(), "docs/claims.md", registered), "README.md", readme), kit.ExitClean, "1 rows, 1 markers")
		})
	}

	expect(t, with(with(base(), "docs/claims.md", registered), "README.md", "`acme ab` contacts no host."+marked+"\n"),
		kit.ExitViolation, "CLAIM004 README.md:1:")

	bare := strings.Replace(registered, `\|`, "|", 1)
	expect(t, with(base(), "docs/claims.md", bare), kit.ExitViolation, "CLAIM006 docs/claims.md:7: malformed row: 8 columns, want 7")
}

// TestCRLFInput: a checkout with CRLF line ends gives the result of the same
// tree with LF, for a clean tree and for each kind of finding.
func TestCRLFInput(t *testing.T) {
	t.Parallel()

	row := strings.Replace(goodRow, "| README.md |", "| README.md; docs/guide.md |", 1)
	other := "| CLM-acme-doc | Acme has limits. | docs/guide.md | doc:docs/guide.md#stated-limits | doc | S1 | active |\n" +
		"| CLM-acme-job | Acme is measured. | docs/guide.md | job:ci / bench | job | S1 | active |\n"

	clean := base()
	clean["docs/claims.md"] = registerHead + row + other
	clean["docs/guide.md"] = "# Guide\n\n<!-- claim: CLM-acme-no-host -->\n`acme` contacts\nno host.\n\nNext.\n\n## Stated limits\n\n" +
		"Acme has limits. <!-- claim: CLM-acme-doc -->\n\nAcme is measured. <!-- claim: CLM-acme-job -->\n\n" +
		"<!-- claims:quote -->\n```\nNot a sandbox.\n```\n"
	clean[".github/workflows/ci.yml"] = "name: ci\n\njobs:\n  bench:\n    name: bench\n"

	broken := func(path, old, replacement string) map[string]string {
		files := map[string]string{}
		for name, content := range clean {
			files[name] = content
		}

		if !strings.Contains(files[path], old) {
			t.Fatalf("%s does not contain %q", path, old)
		}

		files[path] = strings.Replace(files[path], old, replacement, 1)

		return files
	}

	for name, tc := range map[string]struct {
		files map[string]string
		code  int
		want  string
	}{
		"clean":            {clean, kit.ExitClean, "0 findings"},
		"marker, no row":   {broken("README.md", "CLM-acme-no-host", "CLM-acme-other"), kit.ExitViolation, "CLAIM001 README.md:3:"},
		"row, no marker":   {broken("docs/guide.md", "<!-- claim: CLM-acme-doc -->", ""), kit.ExitViolation, "CLAIM002 docs/claims.md:8:"},
		"no anchor":        {broken("docs/guide.md", "## Stated limits", "## Other"), kit.ExitViolation, "CLAIM003 docs/claims.md:8:"},
		"no job":           {broken(".github/workflows/ci.yml", "name: bench", "name: other"), kit.ExitViolation, "CLAIM003 docs/claims.md:9:"},
		"other text":       {broken("docs/guide.md", "contacts\nno host", "contacts\nfew hosts"), kit.ExitViolation, "CLAIM004 docs/guide.md:3:"},
		"phrase, wrapped":  {broken("docs/guide.md", "Next.", "It can\nnever fail."), kit.ExitViolation, "CLAIM005 docs/guide.md:7:"},
		"malformed status": {broken("docs/claims.md", "| active |", "| maybe |"), kit.ExitViolation, "CLAIM006 docs/claims.md:7:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			lf := expect(t, tc.files, tc.code, tc.want)

			crlf := map[string]string{}
			for path, content := range tc.files {
				crlf[path] = strings.ReplaceAll(content, "\n", "\r\n")
			}

			if diff := cmp.Diff(lf, expect(t, crlf, tc.code, tc.want)); diff != "" {
				t.Errorf("CRLF output differs from LF (-lf +crlf):\n%s", diff)
			}
		})
	}
}

// damaged returns seed cut at every byte, and seed with each fragment that
// the parsers give a meaning inserted at every byte.
func damaged(seed string) []string {
	inputs := []string{seed}
	fragments := []string{
		"|", `\`, `\|`, "\n", "\r\n", "\r", "```", "\n~~~\n", "<!--", "-->", "<!-- claims:quote -->", "// claims:quote\n",
		"<!-- claim: X -->", "// claim: ", `data-claim=""`, `" + "`, "&#0;", "\x00", "\xff", "\u200b", "**", "--",
	}

	for i := range len(seed) + 1 {
		inputs = append(inputs, seed[:i])

		for _, fragment := range fragments {
			inputs = append(inputs, seed[:i]+fragment+seed[i:])
		}
	}

	return inputs
}

// TestDamagedRegisterIsNeverSilentlyAccepted: whatever happens to the bytes of
// a register, the parser returns an error, or rows that each hold every field
// or have a finding at their line.
func TestDamagedRegisterIsNeverSilentlyAccepted(t *testing.T) {
	t.Parallel()

	for _, input := range damaged(registerHead + goodRow + `| CLM-acme-two | a \| b | README.md | doc:README.md#acme | doc | S1 | withdrawn 2027-03-01 |` + "\n") {
		reg, err := parseRegister("docs/claims.md", input)
		if err != nil {
			continue
		}

		reported := map[int]bool{}
		for _, f := range reg.findings {
			reported[f.Line] = true
		}

		for _, r := range reg.rows {
			switch {
			case r.line < 1 || r.line > strings.Count(input, "\n")+1:
				t.Fatalf("row at line %d of %q", r.line, input)
			case r.malformed != reported[r.line]:
				t.Fatalf("row at line %d: malformed %t, reported %t, in %q", r.line, r.malformed, reported[r.line], input)
			case !r.malformed && (reg.byID[r.id] != r || r.claim == "" || r.status == "active" && len(r.where) == 0 ||
				!strings.HasPrefix(r.backing, r.kind+":")):
				t.Fatalf("row at line %d lacks a field and has no finding, in %q", r.line, input)
			}
		}
	}
}

// TestDamagedTextHidesNoLaterPhrase: no damage to a text switches the word
// list or the markers off for a paragraph after it.
func TestDamagedTextHidesNoLaterPhrase(t *testing.T) {
	t.Parallel()

	const planted = "Acme is unbreakable. <!-- claim: CLM-acme-planted -->"

	seed := "# Acme\n\nText. <!-- claim: CLM-acme-one -->\n\n<!-- claims:quote -->\n```\nNot a sandbox.\n```\n\n" +
		"// claim: CLM-acme-two\nconst m = \"a\" + \"b\"\n"

	for _, input := range damaged(seed) {
		text := input + "\n\n" + planted + "\n"
		last := strings.Count(text, "\n")
		result := scanText("README.md", text, []string{"unbreakable"}, true)

		if !slices.ContainsFunc(result.findings, func(f finding) bool { return f.Code == "CLAIM005" && f.Line == last }) {
			t.Fatalf("the phrase at line %d is not found in %q", last, text)
		}

		if !slices.ContainsFunc(result.markers, func(m marker) bool { return m.id == "CLM-acme-planted" && m.line == last }) {
			t.Fatalf("the marker at line %d is not found in %q", last, text)
		}
	}
}

// TestNoHostClaimsAreBackedByTheEgressJob: a statement that a command contacts
// no host is backed by the run of that command in a network namespace, not by
// a reading of the build graph.
func TestNoHostClaimsAreBackedByTheEgressJob(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../../docs/claims.md")
	if err != nil {
		t.Fatal(err)
	}

	reg, err := parseRegister("docs/claims.md", string(content))
	if err != nil {
		t.Fatal(err)
	}

	found := 0

	for _, r := range reg.rows {
		if r.status != "active" || !strings.Contains(r.claim, "contacts no host") {
			continue
		}

		found++

		if r.backing != "job:ci / egress" {
			t.Errorf("docs/claims.md:%d: %s is backed by %s, want job:ci / egress", r.line, r.id, r.backing)
		}
	}

	if found < 3 {
		t.Errorf("%d active rows say \"contacts no host\", want at least 3: the register was not read", found)
	}
}
