// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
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

func TestGuardRemoveRefusesSymlinkConfigRoot(t *testing.T) {
	for _, rootName := range []string{"default", "relocated", "relocated-trailing-separator"} {
		for _, state := range []string{"existing", "created", "edited"} {
			t.Run(rootName+"/"+state, func(t *testing.T) {
				dir, settings := guardHome(t, "observe", "2.1.327")
				cfg := filepath.Dir(settings)
				if rootName == "default" {
					cfg = filepath.Join(dir, "home", ".claude")
					if err := os.Rename(filepath.Dir(settings), cfg); err != nil {
						t.Fatal(err)
					}
					t.Setenv("CLAUDE_CONFIG_DIR", "")
					settings = filepath.Join(cfg, "settings.json")
				}
				if rootName == "relocated-trailing-separator" {
					t.Setenv("CLAUDE_CONFIG_DIR", cfg+string(filepath.Separator))
				}
				if state == "created" {
					if err := os.Remove(settings); err != nil {
						t.Fatal(err)
					}
				}
				if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
					t.Fatalf("apply: exit %d; stderr: %s", code, errs)
				}
				if state == "edited" {
					r, err := os.OpenRoot(cfg)
					if err != nil {
						t.Fatal(err)
					}
					data, err := r.ReadFile("settings.json")
					if err != nil {
						t.Fatal(err)
					}
					data = bytes.Replace(data, []byte(`"model": "opus"`), []byte(`"model": "sonnet"`), 1)
					if err := r.WriteFile("settings.json", data, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := r.Close(); err != nil {
						t.Fatal(err)
					}
				}
				outside := filepath.Join(dir, "outside")
				if err := os.Rename(cfg, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, cfg); err != nil {
					t.Fatal(err)
				}
				before := tree(t, outside)
				stateDir := filepath.Join(dir, "home", ".secruna")
				beforeState := tree(t, stateDir)
				code, _, errs := guardRemove(t, "--client", "claude-code", "--scope", "user")
				if code != cli.ExitUsage || !strings.Contains(errs, "outside the configuration root") {
					t.Errorf("remove: exit %d; stderr: %s; want refusal with exit 2", code, errs)
				}
				if diff := cmp.Diff(before, tree(t, outside)); diff != "" {
					t.Errorf("remove changed external files (-before +after):\n%s", diff)
				}
				if diff := cmp.Diff(beforeState, tree(t, stateDir)); diff != "" {
					t.Errorf("remove changed state or logs (-before +after):\n%s", diff)
				}
				if got, err := os.Readlink(cfg); err != nil || got != outside {
					t.Errorf("configuration link changed: %q, %v", got, err)
				}
			})
		}
	}
}

// TestGuardRemoveSystemRoot: at system scope the configuration root is the client's managed directory of B.2, never
// the file system root, so a manifest path elsewhere on the machine is refused by the root check.
func TestGuardRemoveSystemRoot(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex", "other"} {
		got := cli.ConfigRoots(apply.Install{Client: client, Scope: "system"})
		if diff := cmp.Diff(apply.SystemRoots(client, runtime.GOOS), got); diff != "" || slices.Contains(got, string(filepath.Separator)) {
			t.Errorf("%s: system roots %v (-want +got):\n%s", client, got, diff)
		}
	}
}
