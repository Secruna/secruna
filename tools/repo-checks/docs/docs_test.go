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

func contains(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}

	return false
}

// privacyRow returns the single line of PRIVACY.md that starts with prefix.
func privacyRow(t *testing.T, prefix string) string {
	t.Helper()

	var rows []string

	for _, line := range strings.Split(read(t, "PRIVACY.md"), "\n") {
		if strings.HasPrefix(line, prefix) {
			rows = append(rows, line)
		}
	}

	if len(rows) != 1 {
		t.Fatalf("PRIVACY.md has %d host rows %q, want 1", len(rows), prefix)
	}

	return rows[0]
}

// names reports each text that row does not contain.
func names(t *testing.T, row string, texts ...string) {
	t.Helper()

	for _, text := range texts {
		if !strings.Contains(row, text) {
			t.Errorf("the row does not name %s: %s", text, row)
		}
	}
}

// TestPrivacyListsScanActionHosts checks that the host table of PRIVACY.md
// has a row for the GitHub Action naming the host of its release download
// (install.sh), GitHub code scanning if action.yml can upload SARIF, and the
// token service and Control if scan.sh can upload with the CI identity
// (NFR-0.1).
func TestPrivacyListsScanActionHosts(t *testing.T) {
	row := privacyRow(t, "| `secruna/scan-action` |")

	base := regexp.MustCompile(`(?m)^base=https://([^/]+)/`).FindStringSubmatch(read(t, "integrations/scan-action/install.sh"))
	if base == nil || !strings.Contains(row, "`"+base[1]+"`") {
		t.Errorf("the scan-action row does not name the download host %v: %s", base, row)
	}

	if strings.Contains(read(t, "integrations/scan-action/action.yml"), "upload-sarif@") {
		names(t, row, "code scanning", "`api.github.com`", "`upload-sarif: true`")
	}

	if strings.Contains(read(t, "integrations/scan-action/scan.sh"), "--workload-identity github") {
		names(t, row, "`ACTIONS_ID_TOKEN_REQUEST_URL`", "Control origin", "`upload: true`")
	}
}

// TestPrivacyListsCIIdentityRequests checks that the host table of PRIVACY.md
// has a row for the commands that enrol with a CI identity, naming the token
// service, each Control path of the client and each field of its enrolment
// request (NFR-0.1).
func TestPrivacyListsCIIdentityRequests(t *testing.T) {
	row := privacyRow(t, "| `secruna` (CI identity) |")
	client := read(t, "internal/controlclient/workload.go")

	names(t, row, "`secruna scan --upload --workload-identity", "`secruna login --workload-identity",
		"`ACTIONS_ID_TOKEN_REQUEST_URL`", "configured Control origin", "`Authorization`", "`audience`", "`POST /v1/device/scans`")

	paths := regexp.MustCompile(`"(/v1/[a-z/-]+)"`).FindAllStringSubmatch(client, -1)
	if len(paths) != 2 {
		t.Errorf("the client has %d enrolment paths, want 2: %v", len(paths), paths)
	}

	for _, path := range paths {
		names(t, row, "`POST "+path[1]+"`")
	}

	for name, source := range map[string]string{"workloadRequest": client, "loginStart": read(t, "internal/controlclient/login.go")} {
		body, err := Between(source, "type "+name+" struct {", "}")
		if err != nil {
			t.Fatalf("type %s: %v", name, err)
		}

		fields := regexp.MustCompile(`json:"(\w+)`).FindAllStringSubmatch(body, -1)
		if len(fields) == 0 {
			t.Errorf("type %s has no JSON field", name)
		}

		for _, field := range fields {
			// Only a key refresh sends the id of an earlier enrolment.
			if field[1] != "existing_device_id" {
				names(t, row, "`"+field[1]+"`")
			}
		}
	}
}
