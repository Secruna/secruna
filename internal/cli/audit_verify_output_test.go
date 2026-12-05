// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestAuditVerifyOutputFormats (NFR-0.13): the text, Markdown and JSON outputs of an intact export, of an export
// verified only against its embedded key set, and of a failed export, with NO_COLOR=1. No output carries an
// escape sequence; each names the status and the facts of the result.
func TestAuditVerifyOutputFormats(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	env := generatedAuditEnv(t)
	head, _ := env.model.manifest["last_hash"].(string)

	removed := env.model.clone(t)
	removed.setLines(append(removed.lines()[:2:2], removed.lines()[3:]...))
	gap := removed.write(t)

	for _, tc := range []struct {
		name string
		args []string
		code int
		want map[string][]string // format -> substrings, in order
	}{
		{"intact", []string{env.dir, "--keyset", env.keySet, "--anchor", env.anchor}, 0, map[string][]string{
			"text": {
				"chain intact\n", "status     ok\n",
				"records    6 (erased payloads 0), seq 1 to 6, period 2026-11-22T09:00:00.000Z to 2026-11-22T14:31:44.007Z\n",
				"head       " + head + "\n", "checkpoint seq 6 covers the export\n",
				"anchor     matches the head recorded at seq 3 on 2026-11-22T14:31:05.100Z\n",
				"signature  valid (key secruna-audit-run, key set from --keyset)\n", "key set    sha256:",
			},
			"md": {
				"# secruna audit verify\n", "**chain intact**\n", "| Item | Value |\n", "|---|---|\n", "| status | ok |\n",
				"| head | " + head + " |\n", "| signature | valid (key secruna-audit-run, key set from --keyset) |\n",
			},
			"json": {`"status":"ok"`, `"head_hash":"` + head + `"`, `"key_id":"secruna-audit-run"`, `"keyset":"supplied"`},
		}},
		{"embedded only", []string{env.dir}, 1, map[string][]string{
			"text": {
				"self-consistent; signer not verified\n", "status     self_consistent\n", "anchor     not supplied\n",
				"signature  valid only under the key set embedded in the export (key secruna-audit-run); signer not verified\n",
			},
			"md":   {"**self-consistent; signer not verified**\n", "| status | self_consistent |\n"},
			"json": {`"status":"self_consistent"`, `"keyset":"embedded"`},
		}},
		{"trusted embedded", []string{env.dir, "--trust-embedded-keys"}, 0, map[string][]string{
			"text": {"chain intact\n", "signature  valid (key secruna-audit-run, embedded key set trusted with --trust-embedded-keys)\n"},
			"json": {`"status":"ok"`, `"keyset":"embedded_trusted"`},
		}},
		{"record 3 removed", []string{gap, "--keyset", env.keySet}, 1, map[string][]string{
			"text": {
				"verification failed\n", "status     failed\n", "reason     seq_gap_or_reorder\n",
				"file       audit-2026-11.jsonl\n", "line       3\n", "seq        4\n", "expected   seq 3\n",
			},
			"md":   {"**verification failed**\n", "| reason | seq_gap_or_reorder |\n", "| line | 3 |\n", "| seq | 4 |\n"},
			"json": {`"status":"failed"`, `"reason":"seq_gap_or_reorder"`, `"line":3`, `"seq":4`, `"expected_seq":3`},
		}},
	} {
		for _, format := range []string{"text", "md", "json"} {
			subs, ok := tc.want[format]
			if !ok {
				continue
			}

			t.Run(tc.name+"/"+format, func(t *testing.T) {
				args := append([]string{"audit", "verify", "--format", format}, tc.args...)
				stdout, stderr, code := runCLI(t, args...)

				if code != tc.code {
					t.Errorf("exit %d, want %d; stderr %q", code, tc.code, stderr)
				}

				if strings.ContainsRune(stdout, 0x1b) {
					t.Errorf("output carries an escape sequence with NO_COLOR=1:\n%s", stdout)
				}

				if format == "json" && !json.Valid([]byte(stdout)) {
					t.Errorf("output is not JSON:\n%s", stdout)
				}

				rest := stdout
				for _, s := range subs {
					i := strings.Index(rest, s)
					if i < 0 {
						t.Fatalf("output lacks %q (in order):\n%s", s, stdout)
					}

					rest = rest[i+len(s):]
				}
			})
		}
	}
}

// TestAuditVerifyUsageAndUnreadable: usage errors and unreadable input exit 2 with nothing on stdout and a
// message that does not echo the argument.
func TestAuditVerifyUsageAndUnreadable(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	missing := filepath.Join(t.TempDir(), "no-such-export-7f3a")
	notKeySet := filepath.Join(t.TempDir(), "keyset.json")
	auditWrite(t, notKeySet, []byte(`{"not":"a key set 7f3a"}`))

	noManifest := t.TempDir()
	auditWrite(t, filepath.Join(noManifest, auditJSONL), auditRead(t, filepath.Join(env.dir, auditJSONL)))

	for name, args := range map[string][]string{
		"no argument":         {},
		"two arguments":       {env.dir, env.dir},
		"bad format":          {env.dir, "--format", "sarif"},
		"keyset and trust":    {env.dir, "--keyset", env.keySet, "--trust-embedded-keys"},
		"missing export":      {missing},
		"no manifest":         {noManifest},
		"missing keyset file": {env.dir, "--keyset", missing},
		"keyset not a keyset": {env.dir, "--keyset", notKeySet},
		"missing anchor file": {env.dir, "--keyset", env.keySet, "--anchor", missing},
		"file not the jsonl":  {filepath.Join(env.dir, "anchor.json"), "--keyset", env.keySet},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, code := runCLI(t, append([]string{"audit", "verify"}, args...)...)
			if code != 2 {
				t.Errorf("exit %d, want 2; stdout %q, stderr %q", code, stdout, stderr)
			}

			if stdout != "" {
				t.Errorf("stdout %q, want nothing", stdout)
			}

			if strings.Contains(stderr, "7f3a") {
				t.Errorf("stderr echoes the input: %q", stderr)
			}
		})
	}
}

// TestAuditVerifyJSONLArgument: the JSON Lines file of an export verifies as its directory does.
func TestAuditVerifyJSONLArgument(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	byDir, _, dirCode := runCLI(t, "audit", "verify", env.dir, "--keyset", env.keySet, "--format", "json")
	byFile, _, fileCode := runCLI(t, "audit", "verify", filepath.Join(env.dir, auditJSONL), "--keyset", env.keySet, "--format", "json")

	if diff := cmp.Diff([]any{byDir, dirCode}, []any{byFile, fileCode}); diff != "" {
		t.Errorf("(-dir +file):\n%s", diff)
	}

	if dirCode != 0 {
		t.Errorf("exit %d, want 0: %s", dirCode, byDir)
	}

	if _, err := os.Stat(filepath.Join(env.dir, auditManifest)); err != nil {
		t.Fatal(err)
	}
}
