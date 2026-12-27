// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// auditKeySetOutcome is what the output says about the key sets of a verification.
type auditKeySetOutcome struct {
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Used     string `json:"keyset_sha256"`
	Manifest string `json:"manifest_keyset_sha256"`
}

// TestAuditVerifyManifestKeySetSHA256 (SEC-98): a signed manifest whose keyset_sha256 is not the fingerprint of the
// key set it carries fails with keyset_sha256_mismatch, whichever key set verifies the signer. The member is
// optional in the schema: a manifest without it still verifies.
func TestAuditVerifyManifestKeySetSHA256(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	used := auditDigest(auditCanon(t, env.model.key.keySet()))

	resign := func(change func(map[string]any)) string {
		dir := auditCopy(t, env.dir)
		path := filepath.Join(dir, auditManifest)
		m := auditPayload(t, auditRead(t, path))
		change(m)
		auditWrite(t, path, env.model.key.seal(t, auditExportPT, m))

		return dir
	}
	wrong := resign(func(m map[string]any) { m["keyset_sha256"] = "sha256:" + strings.Repeat("11", 32) })
	absent := resign(func(m map[string]any) { delete(m, "keyset_sha256") })
	mismatch := auditKeySetOutcome{Status: "failed", Reason: "keyset_sha256_mismatch"}

	for name, tc := range map[string]struct {
		args []string
		want auditKeySetOutcome
		code int
	}{
		"wrong, --keyset":              {[]string{wrong, "--keyset", env.keySet}, mismatch, 1},
		"wrong, embedded only":         {[]string{wrong}, mismatch, 1},
		"wrong, --trust-embedded-keys": {[]string{wrong, "--trust-embedded-keys"}, mismatch, 1},
		"absent, --keyset":             {[]string{absent, "--keyset", env.keySet}, auditKeySetOutcome{Status: "ok", Used: used}, 0},
		"right, --keyset":              {[]string{env.dir, "--keyset", env.keySet}, auditKeySetOutcome{Status: "ok", Used: used}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, code := runCLI(t, append([]string{"audit", "verify", "--format", "json"}, tc.args...)...)

			var got auditKeySetOutcome
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("output is not JSON (%v); exit %d, stderr %q", err, code, stderr)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" || code != tc.code {
				t.Errorf("exit %d (want %d), outcome (-want +got):\n%s", code, tc.code, diff)
			}
		})
	}
}

// TestAuditVerifyOtherSuppliedKeySet: a supplied key set that lists the signer but is not the one in the manifest,
// as after a key rotation, verifies the export, and every format shows the manifest's fingerprint beside its own.
func TestAuditVerifyOtherSuppliedKeySet(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	embedded := auditDigest(auditCanon(t, env.model.key.keySet()))

	rotated := env.model.key.keySet()
	keys, _ := rotated["keys"].([]any)
	next, _ := auditGeneratedKey(t, "secruna-audit-next").keySet()["keys"].([]any)
	rotated["keys"] = append(keys, next...)
	keySet := filepath.Join(t.TempDir(), "rotated.json")
	auditWrite(t, keySet, auditMarshal(t, rotated))

	used := auditDigest(auditCanon(t, rotated))

	for format, want := range map[string]string{
		"text": "key set    " + used + "\nin export  " + embedded + " (another key set)\n",
		"md":   "| key set | " + used + " |\n| in export | " + embedded + " (another key set) |\n",
		"json": `"keyset_sha256":"` + used + `","manifest_keyset_sha256":"` + embedded + `"`,
	} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, code := runCLI(t, "audit", "verify", env.dir, "--keyset", keySet, "--format", format)
			if code != 0 || !strings.Contains(stdout, want) {
				t.Errorf("exit %d (want 0), stderr %q, output lacks %q:\n%s", code, stderr, want, stdout)
			}
		})
	}
}
