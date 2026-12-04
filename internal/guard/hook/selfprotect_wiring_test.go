// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSelfProtectionWired (FR-3.18, guard-runtime §10.1-§10.2): the hook's built-in
// layer is internal/guard/selfprotect's, with the protected set of the host. With a Guard home
// named through a symbolic link (as /tmp is on macOS), a write into it, a write into a
// repository's .secruna directory, a Guard state command and a manifest file of applied.json
// are each blocked by their built-in rule, in enforce and in an interactive session.
func TestSelfProtectionWired(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	link := filepath.Join(t.TempDir(), "home-link")
	if err := os.Symlink(f.home, link); err != nil {
		t.Fatal(err)
	}
	registration := filepath.Join(f.repo, "acme-registration.json")
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"enforce","files":[{"path":"`+registration+`"}]}]}`))
	f.home = link
	for _, tc := range []struct{ command, rule string }{
		{"echo x > " + filepath.Join(link, "policy.yaml"), "builtin/guard-files-write"},
		{"rm .secruna/policy.yaml", "builtin/guard-files-write"},
		{"secruna guard pause", "builtin/guard-commands"},
		{"echo x > " + registration, "builtin/guard-files-write"},
	} {
		before := len(f.records("guard.decision"))
		denyReason(t, f.run("", f.payload(tc.command)))
		recs := f.records("guard.decision")
		if len(recs) != before+1 || recs[before]["decision"] != "blocked" || recs[before]["rule_id"] != tc.rule {
			t.Errorf("%s: want one Blocked decision by %s, got %v", tc.command, tc.rule, recs[before:])
		}
	}
}

// TestSelfProtectionUnreadableManifest: an applied.json that is not a manifest leaves the hook
// without a protected set, and it fails closed instead of deciding without one.
func TestSelfProtectionUnreadableManifest(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	f.write("state/applied.json", []byte("{not json"))
	if got := f.run("", f.payload("git status")); got != wantClosed() {
		t.Fatalf("want fail_closed, got %+v", got)
	}
}
