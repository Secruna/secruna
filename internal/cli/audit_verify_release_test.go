// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !testkeys

package cli_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestAuditVerifyRefusesFixtureTestKey (SEC-7, S9): the committed fixture is signed with
// the marked audit TEST key, which a release build refuses through sign.Accept. Whichever key set is used, the
// command fails with manifest_signature and says that a test key was refused; it never reports intact.
func TestAuditVerifyRefusesFixtureTestKey(t *testing.T) {
	t.Parallel()

	keySet := filepath.Join(auditFixture, "test-keyset.json")

	for name, extra := range map[string][]string{
		"--keyset":              {"--keyset", keySet},
		"embedded only":         nil,
		"--trust-embedded-keys": {"--trust-embedded-keys"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			args := append([]string{"audit", "verify", auditFixture, "--format", "json"}, extra...)
			stdout, stderr, code := runCLI(t, args...)

			var got struct {
				Status string `json:"status"`
				Reason string `json:"reason"`
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("output is not JSON (%v); exit %d, stderr %q", err, code, stderr)
			}

			want := struct{ Status, Reason, Detail string }{"failed", "manifest_signature", "test_key_refused"}
			if diff := cmp.Diff(want, struct{ Status, Reason, Detail string }(got)); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}

			if code != 1 {
				t.Errorf("exit %d, want 1", code)
			}
		})
	}
}
