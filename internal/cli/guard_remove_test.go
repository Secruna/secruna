// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/platform/tty"
)

// guardRemove runs guard remove as a person at a terminal who types back the code (§10.2).
func guardRemove(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return guardRemoveAs(t, typist(&codeTerm{}), false, args...)
}

// guardRemoveAs runs guard remove with the given caller inputs and effective user.
func guardRemoveAs(t *testing.T, caller tty.Inputs, root bool, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.RunGuardRemove(cli.WithCaller(t.Context(), caller, root), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestGuardRemoveRestoresOriginal: apply then remove through the commands leaves the settings byte-identical and
// logs guard.removed with byte_identical true in the local event log (guard-runtime §11.3 step 5).
func TestGuardRemoveRestoresOriginal(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("apply: exit %d; stderr:\n%s", code, errs)
	}
	code, out, errs := guardRemove(t, "--client", "claude-code", "--scope", "user")
	if code != cli.ExitOK || !strings.Contains(out, "byte-identical") {
		t.Fatalf("remove: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatalf("settings not restored:\n%s", got)
	}
	logs, err := filepath.Glob(filepath.Join(dir, "home", ".secruna", "events", "*.jsonl"))
	var events []byte
	for _, p := range logs {
		b, rerr := os.ReadFile(p)
		events, err = append(events, b...), errors.Join(err, rerr)
	}
	if err != nil || !bytes.Contains(events, []byte(`"guard.removed"`)) || !bytes.Contains(events, []byte(`"byte_identical":true`)) {
		t.Fatalf("guard.removed not logged (%v):\n%s", err, events)
	}
}

// TestGuardRemoveExitsTwo: acceptance 3 at the command. A refused remove (here an unparsable manifest) exits 2 and
// writes nothing; so does an unknown scope.
func TestGuardRemoveExitsTwo(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("apply: exit %d; stderr:\n%s", code, errs)
	}
	applied, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := guardRemove(t, "--scope", "galaxy"); code != cli.ExitUsage {
		t.Fatalf("unknown scope: exit %d, want 2", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "home", ".secruna", "state", "applied.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := guardRemove(t)
	if code != cli.ExitUsage || !strings.Contains(errs, "secruna guard remove:") {
		t.Fatalf("exit %d, stderr %q; want 2", code, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, applied) {
		t.Fatal("a refused remove wrote the settings")
	}
}
