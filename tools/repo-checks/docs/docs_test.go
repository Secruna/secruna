// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/claims"
)

const root = "../../.."

func read(t *testing.T, file string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}

	return string(content)
}

// TestSecurityPolicyBaseline compares SECURITY.md with the text block of
// the local policy baseline, ignoring claims marker lines and the contact placeholders
// (SEC-145).
func TestSecurityPolicyBaseline(t *testing.T) {
	want, err := os.ReadFile("testdata/security-policy.md")
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(Normalise(string(want)), Normalise(read(t, "SECURITY.md"))); diff != "" {
		t.Errorf("SECURITY.md differs from the local policy baseline (-baseline +SECURITY.md):\n%s", diff)
	}
}

// TestNormaliseIgnoresOnlyMarkersAndContacts proves that the comparison above
// can fail: a changed word, a removed line or a banner still differs.
func TestNormaliseIgnoresOnlyMarkersAndContacts(t *testing.T) {
	policy := "# Security policy\n\n- Or e-mail security@secruna.com.\n\nThese are targets, not guarantees:\n"

	same := map[string]string{
		"marker line": strings.Replace(policy, "These", "<!-- claims:quote -->\nThese", 1),
		"contact":     strings.Replace(policy, "security@secruna.com", "https://github.com/secruna/secruna/security/advisories/new", 1),
		"trailing":    policy + "\n\n",
	}
	for name, text := range same {
		if Normalise(text) != Normalise(policy) {
			t.Errorf("%s: differs, want equal", name)
		}
	}

	differ := map[string]string{
		"changed word": strings.Replace(policy, "guarantees", "promises", 1),
		"removed line": strings.Replace(policy, "These are targets, not guarantees:\n", "", 1),
		"banner":       strings.Replace(policy, "\n\n", "\n\n> **Status: pre-alpha.**\n\n", 1),
		"other e-mail": strings.Replace(policy, "security@secruna.com", "someone@example.com", 1),
	}
	for name, text := range differ {
		if Normalise(text) == Normalise(policy) {
			t.Errorf("%s: equal, want a difference", name)
		}
	}
}

// userDocuments are the user documents: the root documents and the Scan
// user guide (docs/scan/*.md; the generated rule pages are not part of it).
func userDocuments(t *testing.T) []string {
	t.Helper()

	guide, err := filepath.Glob(filepath.Join(root, "docs", "scan", "*.md"))
	if err != nil {
		t.Fatal(err)
	}

	files := []string{"README.md", "PRIVACY.md", "SECURITY.md"}
	for _, file := range guide {
		rel, _ := filepath.Rel(root, file)
		files = append(files, filepath.ToSlash(rel))
	}

	return files
}

// cardWords is the list of overclaiming words that user documents avoid.
func cardWords() []string { return []string{"guarantee", "secure by default", "prevents all"} }

// TestUserDocumentsAvoidCardWords applies the word list of cardWords to the
// user documents, honouring claims:quote as the claims check does (SEC-1).
func TestUserDocumentsAvoidCardWords(t *testing.T) {
	files := userDocuments(t)
	if !contains(files, "docs/scan/README.md") {
		t.Errorf("docs/scan/README.md (the Scan user guide) does not exist; files: %v", files)
	}

	for _, file := range files {
		for _, hit := range claims.Forbidden(file, read(t, file), cardWords()) {
			t.Errorf("%s:%s", file, hit)
		}
	}
}

// TestCardWordsAreFoundOutsideAQuote proves that the test above can fail and
// that only a claims:quote marker exempts a line.
func TestCardWordsAreFoundOutsideAQuote(t *testing.T) {
	for _, text := range []string{"We guarantee it.\n", "It is Secure-by-default.\n", "It prevents\nall leaks.\n"} {
		if len(claims.Forbidden("README.md", text, cardWords())) == 0 {
			t.Errorf("%q: no hit, want one", text)
		}

		if quoted := "<!-- claims:quote -->\n" + text; len(claims.Forbidden("README.md", quoted, cardWords())) != 0 {
			t.Errorf("%q under claims:quote: hit, want none", text)
		}
	}
}

// TestScanDocsOmitUnsupportedPromises prevents the return of assertions
// about atomic output and help parity for which no behavioural test exists.
func TestScanDocsOmitUnsupportedPromises(t *testing.T) {
	guide := strings.Join(strings.Fields(read(t, "docs/scan/README.md")), " ")
	for _, promise := range []string{
		"nothing is written then",
		"`secruna scan --help` prints the same list",
	} {
		if strings.Contains(guide, promise) {
			t.Errorf("Scan guide contains unsupported promise %q", promise)
		}
	}
}

// steps are the commands of the archive quick start, in the order the install
// matrix runs them (.github/workflows/install-matrix.yml, QS-BEGIN to QS-END).
func steps() []*regexp.Regexp {
	return []*regexp.Regexp{
		regexp.MustCompile(`curl -fsSL -o `),
		regexp.MustCompile(`verify-blob --bundle \S*checksums\.txt\.sigstore\.json`),
		regexp.MustCompile(`--certificate-oidc-issuer https://token\.actions\.githubusercontent\.com \S*checksums\.txt`),
		regexp.MustCompile(`awk -v f=\S+ '\$2 == f' \S*checksums\.txt`),
		regexp.MustCompile(`grep -c \. `),
		regexp.MustCompile(`sha256sum -c `),
		regexp.MustCompile(`tar -xzf `),
		regexp.MustCompile(`(secruna|"\$@") version\b`),
		regexp.MustCompile(`scan --quiet --deterministic --output "?md=\S+ --output "?json=\S+ `),
	}
}

var identity = regexp.MustCompile(`--certificate-identity-regexp '([^']+)'`)

// TestQuickStartMatchesInstallMatrix checks that the README quick start is the
// command sequence of the install matrix's archive channel, with the same
// signing identity (NFR-1.6).
func TestQuickStartMatchesInstallMatrix(t *testing.T) {
	readme, err := Between(read(t, "README.md"), "<!-- quick-start:begin -->", "<!-- quick-start:end -->")
	if err != nil {
		t.Fatalf("README.md quick start: %v", err)
	}

	matrix, err := Between(read(t, ".github/workflows/install-matrix.yml"), "# QS-BEGIN", "# QS-END")
	if err != nil {
		t.Fatalf("install-matrix.yml: %v", err)
	}

	got, want := identity.FindStringSubmatch(readme), identity.FindStringSubmatch(matrix)
	if got == nil || want == nil || got[1] != want[1] {
		t.Errorf("signing identity: README %v, install matrix %v", got, want)
	}

	lines := strings.Split(strings.ReplaceAll(readme, "\\\n", " "), "\n")
	next := 0

	for _, step := range steps() {
		if !step.MatchString(matrix) {
			t.Errorf("the install matrix has no step %q", step)
		}

		found := false

		// Two steps may share one logical line (a command continued with "\").
		for i := next; i < len(lines) && !found; i++ {
			if found = step.MatchString(lines[i]); found {
				next = i
			}
		}

		if !found {
			t.Errorf("the README quick start has no step %q after the previous one", step)
		}
	}
}

func contains(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}

	return false
}
