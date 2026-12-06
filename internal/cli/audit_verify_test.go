// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build testkeys

package cli_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The golden tests of secruna audit verify over the committed fixture, which is signed with the marked audit
// TEST key of the design examples. Only a build with the tag testkeys accepts that key (SEC-7), so this file
// runs with tools/go test -tags testkeys ./internal/cli (the default build runs the same
// cases on a re-signed copy in audit_verify_cases_test.go).

// auditTestKey is the marked audit TEST key of docs/examples/audit, derived from its public seed as
// audit_ref.py does. Release builds refuse it.
func auditTestKey() auditKey {
	seed := sha256.Sum256([]byte("secruna-audit-TEST-ONLY-key-do-not-trust"))
	return auditKey{kid: auditKeyIDTest, priv: ed25519.NewKeyFromSeed(seed[:])}
}

// fixtureAuditEnv is the committed fixture as it is, with its test key set and the customer's anchor.
func fixtureAuditEnv(t *testing.T) auditEnv {
	t.Helper()

	return auditEnv{
		dir: auditFixture, keySet: filepath.Join(auditFixture, "test-keyset.json"),
		anchor: filepath.Join(auditFixture, "anchor.json"), model: loadAuditExport(t, auditTestKey()),
	}
}

// TestAuditVerifyGolden is acceptance criterion 4: the 17 cases of audit_ref.py give the status, reason and
// position that the reference script prints, and the exit codes of control-plane §11.5.
func TestAuditVerifyGolden(t *testing.T) {
	t.Parallel()
	runAuditCases(t, fixtureAuditEnv)
}

// TestAuditVerifyCriterion1: with the fixture's key set, chain intact and the head hash, exit 0; with only the
// embedded key set, self_consistent and exit 1 (SEC-98).
func TestAuditVerifyCriterion1(t *testing.T) {
	t.Parallel()

	keySet := filepath.Join(auditFixture, "test-keyset.json")

	stdout, stderr, code := runCLI(t, "audit", "verify", auditFixture, "--keyset", keySet)
	want := `chain intact
status     ok
records    6 (erased payloads 0), seq 1 to 6, period 2026-11-22T09:00:00.000Z to 2026-11-22T14:31:44.007Z
head       sha256:f5d6958e27d0a984b44d322951c313a0fd87685a45d6e81070c19ea9061e674b
checkpoint seq 6 covers the export
anchor     not supplied
signature  valid (key secruna-audit-TEST, key set from --keyset)
key set    ` + auditDigest(auditCanon(t, auditUnmarshal(t, auditRead(t, keySet)))) + "\n"

	if diff := cmp.Diff(want, stdout); diff != "" || code != 0 {
		t.Errorf("exit %d (want 0), stderr %q, output (-want +got):\n%s", code, stderr, diff)
	}

	stdout, _, code = runCLI(t, "audit", "verify", auditFixture)
	if code != 1 || !strings.Contains(stdout, "status     self_consistent\n") {
		t.Errorf("without --keyset: exit %d (want 1), output:\n%s", code, stdout)
	}
}

// TestAuditVerifyCriteria2to5Text: the text output of criteria 2, 3 and 5 names the reason and the position.
func TestAuditVerifyCriteria2to5Text(t *testing.T) {
	t.Parallel()

	env := fixtureAuditEnv(t)

	truncated := auditCopy(t, env.dir)
	auditWrite(t, filepath.Join(truncated, auditJSONL), []byte(strings.Join(env.model.lines()[:5], "\n")+"\n"))

	removed := env.model.clone(t)
	removed.setLines(append(removed.lines()[:2:2], removed.lines()[3:]...))

	rewritten := auditRewritten(t, env.model)

	for name, tc := range map[string]struct {
		args []string
		want []string
	}{
		"2 last line removed": {
			[]string{truncated, "--keyset", env.keySet},
			[]string{"reason     file_hash_mismatch\n", "file       audit-2026-11.jsonl\n"},
		},
		"3 record 3 removed": {
			[]string{removed.write(t), "--keyset", env.keySet},
			[]string{"reason     seq_gap_or_reorder\n", "line       3\n", "seq        4\n"},
		},
		"5 rewritten, no anchor": {[]string{rewritten, "--keyset", env.keySet}, []string{"chain intact\n"}},
		"5 rewritten, anchor": {
			[]string{rewritten, "--keyset", env.keySet, "--anchor", env.anchor},
			[]string{"reason     anchor_mismatch\n", "seq        3\n"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stdout, _, code := runCLI(t, append([]string{"audit", "verify"}, tc.args...)...)
			wantCode := 1
			if tc.want[0] == "chain intact\n" {
				wantCode = 0
			}

			if code != wantCode {
				t.Errorf("exit %d, want %d", code, wantCode)
			}

			for _, s := range tc.want {
				if !strings.Contains(stdout, s) {
					t.Errorf("output lacks %q:\n%s", s, stdout)
				}
			}
		})
	}
}

// TestAuditVerifyForeignKeySetRefused: an export re-signed with a foreign key that carries that key's set as its
// own is not a pass by default (exit 1, "self-consistent; signer not verified"); only the explicit
// --trust-embedded-keys gives exit 0, and then a warning that the signer is not verified goes to stderr. The
// independent key set refuses the signature.
func TestAuditVerifyForeignKeySetRefused(t *testing.T) {
	t.Parallel()

	env := fixtureAuditEnv(t)
	foreign := env.model.clone(t)
	foreign.key = auditGeneratedKey(t, env.model.key.kid)
	dir := foreign.write(t)

	const warning = "secruna audit verify: warning: signer not verified; the key set embedded in the export " +
		"is trusted only because --trust-embedded-keys was given\n"

	for _, tc := range []struct {
		name               string
		args               []string
		code               int
		stdout, wantStderr string
	}{
		{"default", nil, 1, "self-consistent; signer not verified\nstatus     self_consistent\n", ""},
		{"trust flag", []string{"--trust-embedded-keys"}, 0, "chain intact\nstatus     ok\n", warning},
		{"independent key set", []string{"--keyset", env.keySet}, 1, "verification failed\nstatus     failed\nreason     manifest_signature\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, code := runCLI(t, append([]string{"audit", "verify", dir}, tc.args...)...)
			if code != tc.code || !strings.HasPrefix(stdout, tc.stdout) {
				t.Errorf("exit %d (want %d), output:\n%s", code, tc.code, stdout)
			}

			if diff := cmp.Diff(tc.wantStderr, stderr); diff != "" {
				t.Errorf("stderr (-want +got):\n%s", diff)
			}
		})
	}
}
