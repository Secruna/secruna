// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

// userDocs are the user documents of Scan v0.1 whose claims the register lists,
// with the least number of markers each must carry.
func userDocs() map[string]int {
	return map[string]int{"README.md": 3, "PRIVACY.md": 6, "docs/scan/README.md": 1}
}

// TestUserDocsClaimsAreListedWithBacking runs the check over the real user
// documents and the real register: each document carries its markers, none of
// them has a finding, and the output lists every marker with its backing
// (NFR-0.14, SEC-1).
func TestUserDocsClaimsAreListedWithBacking(t *testing.T) {
	list := func(context.Context, string) ([]string, error) {
		return []string{"PRIVACY.md", "README.md", "docs/scan/README.md", "docs/release-notes/v0.1.0.md"}, nil
	}

	var stdout, stderr bytes.Buffer

	run(context.Background(), []string{"-root", "../../.."}, &stdout, &stderr, list)

	out := stdout.String()
	if stderr.Len() > 0 {
		t.Fatalf("the check could not run: %s", stderr.String())
	}

	// This backing runs both the real import graph and the read-only scan.
	const noExecution = "test:tools/repo-checks/claims#TestScanNoExecution"
	for _, backing := range []string{
		noExecution,
		"test:tools/repo-checks/claims#TestExecutionImportBoundary",
		"test:internal/cli#TestScanE2E",
		"test:internal/cli#TestScanE2EExecutableSentinels",
	} {
		if !backed("../../..", backing) || !required("../../..", backing) {
			t.Errorf("no-execution evidence must exist and be required: %s", backing)
		}
	}

	ids := map[string]bool{}
	count := map[string]int{}
	privacyBackings := map[string]string{}

	for _, line := range strings.Split(out, "\n") {
		var id, where, backing string
		if n, _ := fmt.Sscanf(line, "claim %s %s backed by %s", &id, &where, &backing); n != 3 {
			continue
		}

		ids[id] = true
		if id == "CLM-scan-no-execution" && backing != noExecution {
			t.Error("the no-execution claim must run the combined structure and end-to-end backing")
		}
		file, _, _ := strings.Cut(where, ":")
		count[file]++
		if file == "PRIVACY.md" {
			privacyBackings[id] = backing
		}

		if !strings.HasPrefix(backing, "test:") && !strings.HasPrefix(backing, "job:") && !strings.HasPrefix(backing, "doc:") {
			t.Errorf("%s: backing %q has no kind", id, backing)
		}
	}
	if !ids["CLM-scan-no-execution"] {
		t.Error("the no-execution claim is missing")
	}

	for file, least := range userDocs() {
		if count[file] < least {
			t.Errorf("%s: %d marked claims listed, want at least %d\n%s", file, count[file], least, out)
		}
	}

	// These privacy statements must remain tied to behavioural tests, rather
	// than becoming unmarked prose or relying on another documentation page.
	for _, claim := range []struct{ id, backing string }{
		{"CLM-scan-client-version-probes", "test:internal/cli#TestDetectVersionsEndToEnd"},
		{"CLM-scan-codex-user-exclusions", "test:internal/scan/discover#TestCodexAuthAndPackagesNeverOpened"},
	} {
		if privacyBackings[claim.id] != claim.backing {
			t.Errorf("privacy claim %s missing with backing %s", claim.id, claim.backing)
		}
	}

	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "CLAIM") {
			continue
		}

		for file := range userDocs() {
			if strings.Contains(line, " "+file+":") || strings.HasSuffix(line, " "+file) {
				t.Errorf("finding in a user document: %s", line)
			}
		}

		for id := range ids {
			if strings.Contains(line, id+" ") || strings.HasSuffix(line, id) {
				t.Errorf("finding for a listed claim: %s", line)
			}
		}
	}
}
