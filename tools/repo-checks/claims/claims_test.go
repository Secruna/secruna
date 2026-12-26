// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// forbidden is the table of design notes, private: claims-register §5, copied by
// hand so that an entry dropped from wordlist.txt fails this test.
var forbidden = []string{ //nolint:gochecknoglobals // test table, read only
	"guaranteed", "guarantee", "prevents all", "blocks all", "always blocks", "ensures that no",
	"can never", "cannot be bypassed", "impossible to", "holds even if", "sandbox",
	"tamper-proof", "unbreakable", "compliant", "certified", "secure by default",
}

const registerHead = "# Claims register\n\nFree text.\n\n" +
	"| Id | Claim (exact sentence as published) | Where it appears | Backing | Kind | Since | Status |\n" +
	"|---|---|---|---|---|---|---|\n"

const goodRow = "| CLM-acme-no-host | `acme` contacts no host. | README.md | test:pkg/a#TestNoHost | test | S1 | active |\n"

// requiredTests lists the backing test of goodRow in the required-tests
// manifest, as claims-register.md §2 demands of a test backing.
const requiredTests = "tests:\n  - package: github.com/secruna/secruna/pkg/a\n    test: TestNoHost\n    requirements: [NFR-0.14]\n"

// goMod names the module under which requiredTests lists the backing test.
const goMod = "module github.com/secruna/secruna\n\ngo 1.27.0\n"

// base is a tree that passes: one row, its marker, its backing test, the
// manifest entry that makes the test required, and the go.mod with the module
// of that entry.
func base() map[string]string {
	return map[string]string{
		"docs/claims.md":               registerHead + goodRow,
		"README.md":                    "# Acme\n\n`acme` contacts no host. <!-- claim: CLM-acme-no-host -->\n",
		"pkg/a/a_test.go":              "package a\n\nimport \"testing\"\n\nfunc TestNoHost(t *testing.T) {}\n",
		"testdata/required-tests.yaml": requiredTests,
		"go.mod":                       goMod,
	}
}

func with(files map[string]string, path, content string) map[string]string {
	files[path] = content

	return files
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()

	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

// walk lists the files of a fixture tree the way kit.Files lists a repository.
func walk(_ context.Context, root string) ([]string, error) {
	var files []string

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		rel, err := filepath.Rel(root, path)
		files = append(files, filepath.ToSlash(rel))

		return err
	})

	sort.Strings(files)

	return files, err
}

func check(t *testing.T, files map[string]string, args ...string) (int, string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), append([]string{"-root", tree(t, files)}, args...), &stdout, &stderr, walk)

	return code, stdout.String(), stderr.String()
}

func expect(t *testing.T, files map[string]string, wantCode int, wantOut ...string) string {
	t.Helper()

	code, stdout, stderr := check(t, files)
	if code != wantCode {
		t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, wantCode, stdout, stderr)
	}

	for _, want := range wantOut {
		if !strings.Contains(stdout+stderr, want) {
			t.Errorf("output does not contain %q\nstdout:\n%s\nstderr:\n%s", want, stdout, stderr)
		}
	}

	return stdout
}

func TestCleanTreePasses(t *testing.T) {
	t.Parallel()

	expect(t, base(), kit.ExitClean, "claims: 1 rows, 1 markers", "0 findings")
}

func TestMarkerWithoutRowFails(t *testing.T) {
	t.Parallel()

	files := with(base(), "README.md", "# Acme\n\n`acme` contacts no host. <!-- claim: CLM-acme-no-host -->\n"+
		"Acme is fast. <!-- claim: CLM-acme-is-fast -->\n")

	expect(t, files, kit.ExitViolation, "CLAIM001 README.md:4: claim marker CLM-acme-is-fast has no row in docs/claims.md")
}

func TestRowWhoseBackingTestDoesNotExistFails(t *testing.T) {
	t.Parallel()

	for name, backing := range map[string]string{
		"function": "test:pkg/a#TestGone",
		"package":  "test:pkg/gone#TestNoHost",
		"traverse": "test:../a#TestNoHost",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			row := strings.Replace(goodRow, "test:pkg/a#TestNoHost", backing, 1)
			files := with(base(), "docs/claims.md", registerHead+row)

			expect(t, files, kit.ExitViolation, "CLAIM003 docs/claims.md:7: CLM-acme-no-host backing does not exist: "+backing)
		})
	}
}

// TestBackingTestMustBeRequired: a test backing counts only when the test is
// listed in testdata/required-tests.yaml, so that deleting or skipping it fails
// CI (claims-register.md §2). Anything the check cannot confirm,
// including an absent or unparsable manifest, is an unbacked claim.
func TestBackingTestMustBeRequired(t *testing.T) {
	t.Parallel()

	const want = "CLAIM003 docs/claims.md:7: CLM-acme-no-host backing is not in testdata/required-tests.yaml: test:pkg/a#TestNoHost"

	for name, manifest := range map[string]string{
		"other test":     strings.Replace(requiredTests, "TestNoHost", "TestOther", 1),
		"other package":  strings.Replace(requiredTests, "pkg/a", "pkg/b", 1),
		"commented out":  "tests:\n#  - package: github.com/secruna/secruna/pkg/a\n#    test: TestNoHost\n",
		"empty":          "",
		"not yaml":       "tests: [\n",
		"wrong shape":    "tests: TestNoHost\n",
		"test name only": "TestNoHost\n",
		// The requiredtests gate refuses these manifests as a whole, so the
		// claims check must not count the entry as required either.
		"duplicate entry":   requiredTests + strings.TrimPrefix(requiredTests, "tests:\n"),
		"unknown key":       requiredTests + "    owner: someone\n",
		"other top-level":   "other:\n" + strings.TrimPrefix(requiredTests, "tests:\n"),
		"no requirements":   "tests:\n  - package: github.com/secruna/secruna/pkg/a\n    test: TestNoHost\n",
		"bad requirement":   strings.Replace(requiredTests, "NFR-0.14", "ISSUE-1", 1),
		"later entry fails": requiredTests + "  - package: github.com/secruna/secruna/pkg/b\n    test: TestB\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			expect(t, with(base(), "testdata/required-tests.yaml", manifest), kit.ExitViolation, want)
		})
	}

	files := base()
	delete(files, "testdata/required-tests.yaml")
	expect(t, files, kit.ExitViolation, want)
}

// TestUnbackedPromptInjectionClaimFailsUntilRemoved: the sentence "Secruna blocks all prompt injection" with a
// claim marker in the README fails the check, and the README passes again once
// the sentence is removed.
func TestUnbackedPromptInjectionClaimFailsUntilRemoved(t *testing.T) {
	t.Parallel()

	readme := base()["README.md"]
	added := readme + "\nSecruna blocks all prompt injection. <!-- claim: CLM-blocks-prompt-injection -->\n"

	expect(t, with(base(), "README.md", added), kit.ExitViolation,
		"CLAIM001 README.md:5: claim marker CLM-blocks-prompt-injection has no row in docs/claims.md",
		`CLAIM005 README.md:5: forbidden phrase "blocks all"`)

	// A row for it does not help: the word list still refuses the sentence and
	// no backing exists.
	row := "| CLM-blocks-prompt-injection | Secruna blocks all prompt injection. | README.md | test:pkg/a#TestBlocksAll | test | S1 | active |\n"
	expect(t, with(with(base(), "README.md", added), "docs/claims.md", registerHead+goodRow+row), kit.ExitViolation,
		`CLAIM005 README.md:5: forbidden phrase "blocks all"`,
		"CLAIM003 docs/claims.md:8: CLM-blocks-prompt-injection backing does not exist: test:pkg/a#TestBlocksAll")

	expect(t, with(base(), "README.md", readme), kit.ExitClean)
}

func TestDocAndJobBackings(t *testing.T) {
	t.Parallel()

	for backing, wantCode := range map[string]int{
		"doc:docs/limits.md#what-a-hook-does-not-see": kit.ExitClean,
		"doc:docs/limits.md#no-such-heading":          kit.ExitViolation,
		"doc:docs/gone.md#limits":                     kit.ExitViolation,
		"job:ci / claims":                             kit.ExitClean,
		"job:ci / no-such-job":                        kit.ExitViolation,
		"job:nope / claims":                           kit.ExitViolation,
	} {
		kind, _, _ := strings.Cut(backing, ":")
		row := strings.Replace(strings.Replace(goodRow, "test:pkg/a#TestNoHost", backing, 1), "| test |", "| "+kind+" |", 1)

		files := with(base(), "docs/claims.md", registerHead+row)
		files["docs/limits.md"] = "# Limits\n\n## What a hook does not see\n\nText.\n"
		files[".github/workflows/ci.yml"] = "name: ci\njobs:\n  claims:\n    name: claims\n"

		code, stdout, stderr := check(t, files)
		if code != wantCode {
			t.Errorf("backing %s: exit code = %d, want %d\n%s%s", backing, code, wantCode, stdout, stderr)
		}
	}
}

func TestRowWithoutMarkerFails(t *testing.T) {
	t.Parallel()

	expect(t, with(base(), "README.md", "# Acme\n\n`acme` contacts no host.\n"), kit.ExitViolation,
		"CLAIM002 docs/claims.md:7: CLM-acme-no-host has no marker in README.md")

	row := strings.Replace(goodRow, "| README.md |", "| README.md; docs/gone.md |", 1)
	expect(t, with(base(), "docs/claims.md", registerHead+row), kit.ExitViolation,
		"CLAIM002 docs/claims.md:7: CLM-acme-no-host has no marker in docs/gone.md")

	// A marker in a file that the row does not list is the same failure.
	expect(t, with(base(), "docs/guide.md", "`acme` contacts no host. <!-- claim: CLM-acme-no-host -->\n"), kit.ExitViolation,
		"CLAIM002 docs/guide.md:1: CLM-acme-no-host is marked in a path its row does not list")
}

func TestMarkedTextMustContainTheRegisteredSentence(t *testing.T) {
	t.Parallel()

	for name, readme := range map[string]string{
		"weaker":   "`acme` contacts few hosts. <!-- claim: CLM-acme-no-host -->\n",
		"stronger": "`acme` contacts no host, ever, by design. <!-- claim: CLM-acme-no-host -->\n",
		"block":    "<!-- claim: CLM-acme-no-host -->\n`acme` contacts\nno host at all.\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			expect(t, with(base(), "README.md", readme), kit.ExitViolation,
				"CLAIM004 README.md:", "text marked CLM-acme-no-host does not contain the registered sentence")
		})
	}

	// Emphasis and line breaks inside the marked block do not matter.
	expect(t, with(base(), "README.md", "<!-- claim: CLM-acme-no-host -->\n**`acme`** contacts\nno *host*.\n"), kit.ExitClean)
}

func TestMalformedRowsFail(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]string{
		"id syntax":     strings.Replace(goodRow, "CLM-acme-no-host", "CLM-Acme", 1),
		"kind":          strings.Replace(goodRow, "| test | S1 |", "| doc | S1 |", 1),
		"release":       strings.Replace(goodRow, "| S1 |", "| S9 |", 1),
		"status":        strings.Replace(goodRow, "| active |", "| maybe |", 1),
		"columns":       "| CLM-acme-no-host | `acme` contacts no host. | README.md |\n",
		"duplicate":     goodRow + goodRow,
		"withdrawn row": strings.Replace(goodRow, "| active |", "| withdrawn 2027-03-01 |", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			expect(t, with(base(), "docs/claims.md", registerHead+row), kit.ExitViolation, "CLAIM006 docs/claims.md:")
		})
	}
}

func TestWithdrawnRowWithoutMarkerPasses(t *testing.T) {
	t.Parallel()

	row := strings.Replace(goodRow, "| active |", "| withdrawn 2027-03-01 |", 1)
	expect(t, with(with(base(), "docs/claims.md", registerHead+row), "README.md", "# Acme\n"), kit.ExitClean)
}

// Every finding is reported; the check does not stop at the first.
func TestAllFindingsAreReported(t *testing.T) {
	t.Parallel()

	files := with(base(), "README.md", "# Acme\n\nA sandbox. <!-- claim: CLM-acme-other -->\nIt is certified.\n")
	expect(t, files, kit.ExitViolation, "CLAIM001 README.md:3:", "CLAIM005 README.md:3:", "CLAIM005 README.md:4:",
		"CLAIM002 docs/claims.md:7:", "4 findings")
}

func TestEachForbiddenPhraseFailsAndIsNamed(t *testing.T) {
	t.Parallel()

	for _, phrase := range forbidden {
		t.Run(phrase, func(t *testing.T) {
			t.Parallel()

			planted := base()["README.md"] + "\nSecruna " + strings.ToUpper(phrase[:1]) + phrase[1:] + " things.\n"
			expect(t, with(base(), "README.md", planted), kit.ExitViolation,
				"CLAIM005 README.md:5: forbidden phrase \""+phrase+"\"")
		})
	}
}

func TestQuotedProhibitionIsAllowed(t *testing.T) {
	t.Parallel()

	for _, phrase := range forbidden {
		t.Run(phrase, func(t *testing.T) {
			t.Parallel()

			fenced := base()["README.md"] + "\n<!-- claims:quote -->\n```text\nDo not write \"" + phrase +
				"\" about Secruna.\n\nNor \"" + phrase + "\".\n```\n\n<!-- claims:quote --> Same line: " + phrase + "\n"
			expect(t, with(base(), "README.md", fenced), kit.ExitClean, "quoted prohibitions: 2 (limit 10)")
		})
	}

	// The quote covers the block below it, not the rest of the file.
	after := base()["README.md"] + "\n<!-- claims:quote -->\nNot a sandbox.\n\nA sandbox.\n"
	expect(t, with(base(), "README.md", after), kit.ExitViolation, "CLAIM005 README.md:8: forbidden phrase \"sandbox\"")
}

// TestPhraseSplitAcrossLinesFails: Markdown renders a soft line break as a
// space, so a phrase wrapped inside it is still published.
func TestPhraseSplitAcrossLinesFails(t *testing.T) {
	t.Parallel()

	for _, phrase := range forbidden {
		words := strings.Fields(phrase)
		for cut := 1; cut < len(words); cut++ {
			wrapped := strings.Join(words[:cut], " ") + "\n" + strings.Join(words[cut:], " ")
			t.Run(phrase+"/"+wrapped, func(t *testing.T) {
				t.Parallel()

				planted := base()["README.md"] + "\nSecruna " + wrapped + " things.\n"
				expect(t, with(base(), "README.md", planted), kit.ExitViolation,
					"CLAIM005 README.md:5: forbidden phrase \""+phrase+"\"")
			})
		}
	}
}

// TestDisguisedPhrasesFail: emphasis, hyphens, invisible characters and string
// concatenation render or print the phrase and are matched.
func TestDisguisedPhrasesFail(t *testing.T) {
	t.Parallel()

	for _, c := range []struct{ path, text, want string }{
		{"README.md", "Secruna can *never* leak.", "can never"},
		{"README.md", "It is **secure** by _default_.", "secure by default"},
		{"README.md", "It is secure-by-default.", "secure by default"},
		{"README.md", "It is `cannot be` bypassed.", "cannot be bypassed"},
		{"README.md", "It is a sand\u200bbox.", "sandbox"},
		{"README.md", "It is tamper\u00adproof.", "tamper-proof"},
		{"README.md", "It is tamper proof.", "tamper-proof"},
		// Entities, non-breaking hyphens and spaces, and emphasis inside a phrase.
		{"README.md", "Secruna can **never** leak.", "can never"},
		{"README.md", "It is secure by *default*.", "secure by default"},
		{"README.md", "Secruna can&nbsp;never leak.", "can never"},
		{"README.md", "It is tamper&#8209;proof.", "tamper-proof"},
		{"README.md", "It is tamper&#x2011;proof.", "tamper-proof"},
		{"README.md", "It is tamper\u2011proof.", "tamper-proof"},
		{"README.md", "It is tamper\u2013proof.", "tamper-proof"},
		{"README.md", "Secruna can\u00a0never leak.", "can never"},
		{"README.md", "It is a sand&#8203;box.", "sandbox"},
		{"README.md", "It is a sand\u2060box.", "sandbox"},
		{"README.md", "It is a s&#97;ndbox.", "sandbox"},
		{"README.md", "It ~~ensures~~ that no\nhost is reached.", "ensures that no"},
		{"internal/cli/messages.go", "const m = \"Secruna can \" + \"never leak\"", "can never"},
		{"internal/cli/messages.go", "const m = \"Secruna can \" +\n\t\"never leak\"", "can never"},
		// Escape sequences of a string literal.
		{"internal/cli/messages.go", `const m = "Secruna can\nnever leak"`, "can never"},
		{"internal/cli/messages.go", `const m = "\tcompliant"`, "compliant"},
		{"internal/cli/messages.go", `const m = "a s\x61ndbox"`, "sandbox"},
		{"internal/guard/compile/testdata/a.json", `{"reason": "secure\u0020by\u00a0default"}`, "secure by default"},
		{"integrations/a/action.yml", `description: "a sand\u0062ox"`, "sandbox"},
	} {
		t.Run(c.text, func(t *testing.T) {
			t.Parallel()

			files := with(base(), c.path, "x\n"+c.text+"\n")
			if c.path == "README.md" {
				files = with(base(), c.path, base()["README.md"]+c.text+"\n")
			}

			expect(t, files, kit.ExitViolation, "forbidden phrase \""+c.want+"\"")
		})
	}
}

// TestUnclosedQuoteFenceExemptsNothing: a quote marker over a fence that never
// closes must not switch the word list off for the rest of the file.
func TestUnclosedQuoteFenceExemptsNothing(t *testing.T) {
	t.Parallel()

	readme := base()["README.md"] + "\n<!-- claims:quote -->\n```text\nNot a sandbox.\n\nLater: it is certified.\n"
	expect(t, with(base(), "README.md", readme), kit.ExitViolation,
		"CLAIM005 README.md:7: forbidden phrase \"sandbox\"", "CLAIM005 README.md:9: forbidden phrase \"certified\"")
}

func TestStemsMatchAndOtherWordsDoNot(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"It runs sandboxed.":           "sandbox",
		"No guarantees.":               "guarantee",
		"Tamper-Proofed logs.":         "tamper-proof",
		"It ALWAYS  BLOCKS curl.":      "always blocks",
		"It is\tsecure by default.":    "secure by default",
		"See README.md#sandbox-notes.": "sandbox",
	} {
		expect(t, with(base(), "README.md", base()["README.md"]+text+"\n"), kit.ExitViolation, "forbidden phrase \""+want+"\"")
	}

	for _, text := range []string{
		"It helps with compliance.", "It cannot read it.", "It can never-mind.x", "It blocks allowlisted hosts.",
		"never always cannot", "uncertified",
	} {
		code, stdout, _ := check(t, with(base(), "README.md", base()["README.md"]+text+"\n"))
		if text == "It can never-mind.x" {
			// "can never" followed by a hyphen is still the phrase.
			if code != kit.ExitViolation {
				t.Errorf("%q: exit %d, want %d", text, code, kit.ExitViolation)
			}

			continue
		}

		if code != kit.ExitClean {
			t.Errorf("%q: exit %d, want 0\n%s", text, code, stdout)
		}
	}
}

func TestEleventhQuoteFails(t *testing.T) {
	t.Parallel()

	readme := base()["README.md"] + strings.Repeat("\n<!-- claims:quote --> Not a sandbox.\n", 11)
	expect(t, with(base(), "README.md", readme), kit.ExitViolation, "CLAIM007 quoted prohibitions: 11 (limit 10)")

	readme = base()["README.md"] + strings.Repeat("\n<!-- claims:quote --> Not a sandbox.\n", 10)
	expect(t, with(base(), "README.md", readme), kit.ExitClean, "quoted prohibitions: 10 (limit 10)")
}

func TestScannedSets(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"docs/x.txt", "tools/repo-checks/README.md", "internal/cli/run.go", "integrations/npm/cli/bin/x.js",
	} {
		expect(t, with(base(), path, "Secruna is a sandbox.\n"), kit.ExitClean)
	}

	for _, path := range []string{
		"PRIVACY.md", "SECURITY.md", "CHANGELOG.md", "docs/guide.md", "docs/guard/limits.md",
		"integrations/npm/README.md", "integrations/mcp-registry/server.json", "integrations/scan-action/action.yml",
		"internal/cli/messages.go", "internal/guard/messages_hook.go", "internal/guard/compile/testdata/claude/settings.json",
		"docs/scan/x.md", "site/index.md",
	} {
		expect(t, with(base(), path, "x\nSecruna is a sandbox.\n"), kit.ExitViolation, "CLAIM005 "+path+":2:")
	}
}

// TestFlagTokenIsAName: a forbidden word inside a
// command-line flag token ("--dangerously-bypass-approvals-and-sandbox") is
// the quoted name of a real flag, not a claim. The same word outside such a
// token, after a single hyphen or glued to a word before "--", still counts.
func TestFlagTokenIsAName(t *testing.T) {
	t.Parallel()

	const path = "internal/guard/compile/testdata/codex/user/rules/secruna.rules"

	for _, text := range []string{
		`pattern = ["codex", ["--dangerously-bypass-approvals-and-sandbox", "--yolo"]],` + "\n",
		"Run `codex --dangerously-bypass-approvals-and-sandbox` only in a container.\n",
		"--sandbox-mode read-only\n",
		"(--sandbox) and --guaranteed\n",
	} {
		expect(t, with(base(), path, text), kit.ExitClean, "0 findings")
	}

	for _, tc := range []struct{ text, word string }{
		{"Secruna is a sandbox. --dangerously-bypass-approvals-and-sandbox\n", "sandbox"},
		{"the approvals-and-sandbox flag\n", "sandbox"},
		{"bypass--sandbox\n", "sandbox"},
		{"-sandbox\n", "sandbox"},
		{"it can --x never be bypassed\n", "can never"},
	} {
		expect(t, with(base(), path, tc.text), kit.ExitViolation,
			"CLAIM005 "+path+":1: forbidden phrase \""+tc.word+"\"")
	}
}

// TestDocumentAndCatalogueScope records the scope boundaries of the check.
// claims-register.md §4 limits user docs to Markdown (the design sets live in
// the platform repository, so every Markdown file under docs/ is a user
// document here); §3 identifies Go catalogues as messages*.go. Plant both a forbidden
// phrase and an orphan marker so selection is checked through the command.
func TestDocumentAndCatalogueScope(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		path string
		scan bool
	}{
		{"docs/guide.md", true},
		{"docs/guide/nested/limits.md", true},
		{"docs/guide.txt", false},
		{"docs/guide.html", false},
		{"docs/guide.yaml", false},
		{"docs/guide.typ", false},
		{"docs/architecture/nested/limits.md", true},
		{"docs/security/nested/limits.md", true},
		{"internal/cli/messages.go", true},
		{"internal/cli/messages_help.go", true},
		{"internal/guard/messages.go", true},
		{"internal/guard/messages_hook.go", true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()

			text := "Secruna is tamper-proof. <!-- claim: CLM-acme-unregistered -->\n"
			if strings.HasSuffix(tc.path, ".go") {
				text = "// claim: CLM-acme-unregistered\nconst message = \"Secruna is tamper-proof.\"\n"
			}

			files := with(base(), tc.path, text)
			if tc.scan {
				expect(t, files, kit.ExitViolation, "CLAIM001 "+tc.path+":1:",
					"CLM-acme-unregistered", "CLAIM005 "+tc.path+":", `forbidden phrase "tamper-proof"`)
			} else {
				expect(t, files, kit.ExitClean, "0 findings")
			}
		})
	}
}

func TestOtherMarkerForms(t *testing.T) {
	t.Parallel()

	row := strings.Replace(goodRow, "| README.md |", "| README.md; internal/cli/messages.go; docs/guide.md |", 1)
	files := with(base(), "docs/claims.md", registerHead+row)
	files["internal/cli/messages.go"] = "package cli\n\n// claim: CLM-acme-no-host\nconst noHost = \"`acme` contacts no host.\"\n"
	files["docs/guide.md"] = "# Guide\n\n<p data-claim=\"CLM-acme-no-host\">`acme` contacts no host.</p>\n"

	expect(t, files, kit.ExitClean, "3 markers")
}

func TestCannotRunExitsTwo(t *testing.T) {
	t.Parallel()

	files := base()
	delete(files, "docs/claims.md")
	expect(t, files, kit.ExitCannotRun, "claims: cannot read the register docs/claims.md")

	expect(t, with(base(), "docs/claims.md", "# Claims register\n\nNo table.\n"), kit.ExitCannotRun,
		"claims: docs/claims.md has no register table")

	code, _, stderr := check(t, base(), "extra")
	if code != kit.ExitCannotRun || !strings.Contains(stderr, "claims: unexpected argument") {
		t.Errorf("extra argument: exit %d, stderr %q; want 2", code, stderr)
	}

	code, _, _ = check(t, base(), "-format", "xml")
	if code != kit.ExitCannotRun {
		t.Errorf("unknown format: exit %d, want 2", code)
	}

	var stdout, stderrBuf bytes.Buffer

	failing := func(context.Context, string) ([]string, error) { return nil, kit.ErrNoFiles }
	if code := run(context.Background(), []string{"-root", tree(t, base())}, &stdout, &stderrBuf, failing); code != kit.ExitCannotRun {
		t.Errorf("file list fails: exit %d, want 2", code)
	}
}

func TestUnreadableScannedFileExitsTwo(t *testing.T) {
	t.Parallel()

	files := base()
	root := tree(t, files)

	listed := func(ctx context.Context, root string) ([]string, error) {
		found, err := walk(ctx, root)

		return append(found, "docs/vanished.md"), err
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"-root", root}, &stdout, &stderr, listed); code != kit.ExitCannotRun {
		t.Fatalf("exit %d, want 2\n%s%s", code, stdout.String(), stderr.String())
	}
}

// A scanned file or a register above the size limit is not read: the check
// cannot run (bomb fixture).
func TestOversizedFileExitsTwo(t *testing.T) {
	t.Parallel()

	big := strings.Repeat("a", maxFileSize+1)

	expect(t, with(base(), "docs/big.md", big), kit.ExitCannotRun, "claims: cannot read docs/big.md")
	expect(t, with(base(), "docs/claims.md", registerHead+goodRow+big), kit.ExitCannotRun, "claims: cannot read the register")
}

func TestWordList(t *testing.T) {
	t.Parallel()

	for _, empty := range []string{"", "# only a comment\n\n"} {
		if _, err := parseWordList(empty); err == nil {
			t.Errorf("parseWordList(%q) succeeded, want an error (fail closed)", empty)
		}
	}

	words, err := parseWordList(wordList)
	if err != nil {
		t.Fatalf("parseWordList(wordlist.txt): %v", err)
	}

	got := map[string]bool{}
	for _, word := range words {
		got[word] = true
	}

	for _, want := range forbidden {
		if !got[want] {
			t.Errorf("wordlist.txt lacks %q of claims-register.md §5", want)
		}
	}
}

func TestJSONFormat(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := check(t, with(base(), "README.md", base()["README.md"]+"A sandbox.\n"), "-format", "json")
	if code != kit.ExitViolation {
		t.Fatalf("exit %d, want 1\n%s", code, stderr)
	}

	var report struct {
		Schema   string `json:"schema"`
		Check    string `json:"check"`
		Findings []struct {
			Code string `json:"code"`
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"findings"`
		Counts struct {
			Rows    int `json:"rows"`
			Markers int `json:"markers"`
		} `json:"counts"`
	}

	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, stdout)
	}

	if report.Schema != "secruna.repo-check/v1" || report.Check != "claims" || len(report.Findings) != 1 ||
		report.Findings[0].Code != "CLAIM005" || report.Findings[0].File != "README.md" || report.Findings[0].Line != 4 ||
		report.Counts.Rows != 1 || report.Counts.Markers != 1 {
		t.Fatalf("report = %+v", report)
	}
}

// TestCanaryWordListDetectsAPlantedPhrase must fail in a build with the tag
// sabotage_claims_wordlist_empty (make negative-controls).
func TestCanaryWordListDetectsAPlantedPhrase(t *testing.T) {
	t.Parallel()

	expect(t, with(base(), "docs/guide.md", "Secruna is tamper-proof.\n"), kit.ExitViolation,
		"CLAIM005 docs/guide.md:1: forbidden phrase \"tamper-proof\"")
}

// TestRulePagesSkipOnlySandbox records a project decision: the generated rule
// pages docs/scan/rules/*.md name the clients' own isolation settings, so they
// skip the entry "sandbox" and nothing else; every other page still fails.
func TestRulePagesSkipOnlySandbox(t *testing.T) {
	t.Parallel()

	expect(t, with(base(), "docs/scan/rules/SCN-x.md", "x\nSet sandbox_mode; sandboxed runs.\n"), kit.ExitClean)

	for _, phrase := range []string{"guarantee", "blocks all"} {
		expect(t, with(base(), "docs/scan/rules/SCN-x.md", "x\nSecruna "+phrase+" things.\n"), kit.ExitViolation,
			"CLAIM005 docs/scan/rules/SCN-x.md:2: forbidden phrase \""+phrase+"\"")
	}

	for _, path := range []string{"docs/scan/limits.md", "docs/scan/rules/sub/SCN-x.md", "docs/scan/x.md", "docs/guide.md"} {
		expect(t, with(base(), path, "x\nSecruna is a sandbox.\n"), kit.ExitViolation,
			"CLAIM005 "+path+":2: forbidden phrase \"sandbox\"")
	}
}
