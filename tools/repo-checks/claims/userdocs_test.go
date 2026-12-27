// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// userDocs are the user documents of Scan v0.1 with the claim ids that their
// markers carry, in the order of the text. Adding or dropping a marker changes
// this list on purpose.
func userDocs() map[string][]string {
	return map[string][]string{
		"README.md": {
			"CLM-scan-no-host", "CLM-no-telemetry", "CLM-scan-stated-limits", "CLM-quick-start-is-install-matrix",
			"CLM-install-matrix-time-limit", "CLM-release-signature-verification",
		},
		"PRIVACY.md": {
			"CLM-no-telemetry", "CLM-control-device-egress", "CLM-secruna-feed-update-hosts", "CLM-secruna-version-no-host",
			"CLM-scan-no-host", "CLM-mcp-serve-no-host", "CLM-scan-client-version-probes", "CLM-claude-json-three-keys",
			"CLM-scan-codex-user-exclusions", "CLM-pipe-egress", "CLM-pipe-redaction",
		},
		"docs/scan/README.md": {
			"CLM-scan-no-execution", "CLM-scan-redaction-corpus", "CLM-scan-deterministic-output", "CLM-mcp-serve-no-host",
		},
	}
}

// TestUserDocsClaimsAreListedWithBacking runs the check over the real user
// documents and the real register: each document carries its markers, none of
// them has a finding, and the output lists every marker with its backing
// (NFR-0.14, SEC-1).
func TestUserDocsClaimsAreListedWithBacking(t *testing.T) {
	// The check scans the user documents and every document that a register
	// row names, so that a finding anywhere makes the exit code non-zero.
	content, err := readFile("../../..", "docs/claims.md")
	if err != nil {
		t.Fatal(err)
	}

	reg, err := parseRegister("docs/claims.md", content)
	if err != nil {
		t.Fatal(err)
	}

	files := map[string]bool{}
	for file := range userDocs() {
		files[file] = true
	}

	for _, r := range reg.rows {
		for _, where := range r.where {
			files[where] = true
		}
	}

	list := func(context.Context, string) ([]string, error) {
		return slices.Sorted(maps.Keys(files)), nil
	}

	var stdout, stderr bytes.Buffer

	if code := run(context.Background(), []string{"-root", "../../.."}, &stdout, &stderr, list); code != 0 {
		t.Errorf("exit %d, want 0\n%s", code, stdout.String())
	}

	out := stdout.String()
	if stderr.Len() > 0 {
		t.Fatalf("the check could not run: %s", stderr.String())
	}

	module, err := moduleOf("../../..")
	if err != nil {
		t.Fatal(err)
	}

	// This backing runs both the real import graph and the read-only scan.
	const noExecution = "test:tools/repo-checks/claims#TestScanNoExecution"
	for _, backing := range []string{
		noExecution,
		"test:tools/repo-checks/claims#TestExecutionImportBoundary",
		"test:internal/cli#TestScanE2E",
		"test:internal/cli#TestScanE2EExecutableSentinels",
	} {
		if !backed("../../..", backing) || !required("../../..", module, nil, backing) {
			t.Errorf("no-execution evidence must exist and be required: %s", backing)
		}
	}

	listed := map[string][]string{}
	privacyBackings := map[string]string{}

	for _, line := range strings.Split(out, "\n") {
		var id, where, backing string
		if n, _ := fmt.Sscanf(line, "claim %s %s backed by %s", &id, &where, &backing); n != 3 {
			continue
		}

		if id == "CLM-scan-no-execution" && backing != noExecution {
			t.Error("the no-execution claim must run the combined structure and end-to-end backing")
		}

		file, _, _ := strings.Cut(where, ":")
		listed[file] = append(listed[file], id+" "+where)

		if file == "PRIVACY.md" {
			privacyBackings[id] = backing
		}

		if !strings.HasPrefix(backing, "test:") && !strings.HasPrefix(backing, "job:") && !strings.HasPrefix(backing, "doc:") {
			t.Errorf("%s: backing %q has no kind", id, backing)
		}
	}

	// Each document carries exactly the expected markers, and the output lists
	// every marker that the scanner finds in it: none is skipped silently.
	for file, ids := range userDocs() {
		text, err := readFile("../../..", file)
		if err != nil {
			t.Fatal(err)
		}

		var found, foundIDs []string
		for _, m := range scanText(file, text, nil, true).markers {
			found = append(found, fmt.Sprintf("%s %s:%d", m.id, m.file, m.line))
			foundIDs = append(foundIDs, m.id)
		}

		if diff := cmp.Diff(ids, foundIDs); diff != "" {
			t.Errorf("%s: claim markers differ (-want +got):\n%s", file, diff)
		}

		if diff := cmp.Diff(found, listed[file]); diff != "" {
			t.Errorf("%s: markers not listed with a backing (-markers +listed):\n%s", file, diff)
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
}
