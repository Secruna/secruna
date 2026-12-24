// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type snapshotStep struct {
	ID, If, Run string
	Env         map[string]string
}

// snapshotStepByID returns the step with the given id of the job
// release-snapshot in ci.yml.
func snapshotStepByID(t *testing.T, id string) snapshotStep {
	t.Helper()

	var workflow struct {
		Jobs map[string]struct{ Steps []snapshotStep }
	}

	if err := yaml.Unmarshal([]byte(snapshotWorkflow(t)), &workflow); err != nil {
		t.Fatal(err)
	}

	for _, step := range workflow.Jobs["release-snapshot"].Steps {
		if step.ID == id {
			return step
		}
	}

	t.Fatalf("the job release-snapshot has no step %s", id)

	return snapshotStep{}
}

// runSnapshotStep runs a step script in a scratch directory that holds
// dist/release/homebrew/Casks/secruna.rb when cask is not empty, with env
// added to a minimal environment.
func runSnapshotStep(t *testing.T, script, cask string, env ...string) (string, error) {
	t.Helper()

	dir := t.TempDir()
	if cask != "" {
		casks := filepath.Join(dir, "dist", "release", "homebrew", "Casks")
		if err := os.MkdirAll(casks, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(casks, "secruna.rb"), []byte(cask), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "RUNNER_TEMP=" + dir}, env...)
	out, err := cmd.CombinedOutput()

	return string(out), err
}

const caskFixture = "cask \"secruna\" do\n  version \"0.0.0\"\nend\n"

// The snapshot step accepts only the rendered skip line of GoReleaser's
// first hook ("echo " directly before the message, with or without colour
// codes), never the hook's template, the signing line or the line of a build
// without the certificate; it then raises a warning annotation and requires
// the rendered cask.
func TestSnapshotStepWarnsOnlyOnTheRenderedSkipLine(t *testing.T) {
	t.Parallel()

	script := snapshotStepByID(t, "snapshot-skip").Run
	rendered := "   • running hook=echo notarisation skipped: snapshot\n"

	for _, tc := range []struct {
		name, log, cask string
		ok              bool
	}{
		{"rendered", "   • running before hooks\n" + rendered, caskFixture, true},
		{"rendered with colour codes", "\x1b[34m•\x1b[0m running \x1b[2mhook\x1b[0m=echo notarisation skipped: snapshot\x1b[0m\n", caskFixture, true},
		{"template, not rendered", `   • running hook=echo {{ if .IsSnapshot }}notarisation skipped: snapshot{{- else if isEnvSet "MACOS_SIGN_P12" }}notarisation: signing and notarising the darwin binaries{{- else }}notarisation skipped: MACOS_SIGN_P12 is not set{{ end }}` + "\n", caskFixture, false},
		{"template on its own line", "{{ if .IsSnapshot }}notarisation skipped: snapshot\n", caskFixture, false},
		{"signing", "   • running hook=echo notarisation: signing and notarising the darwin binaries\n", caskFixture, false},
		{"no certificate", "   • running hook=echo notarisation skipped: MACOS_SIGN_P12 is not set\n", caskFixture, false},
		{"empty log", "", caskFixture, false},
		{"no cask", rendered, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			logDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(logDir, "snapshot.log"), []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}

			// RUNNER_TEMP is given twice; the later value, the log's directory, applies.
			out, err := runSnapshotStep(t, script, tc.cask, "RUNNER_TEMP="+logDir)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok = %v; output:\n%s", err, tc.ok, out)
			}

			if warned := strings.Contains(out, "::warning::notarisation skipped: snapshot"); warned != tc.ok {
				t.Errorf("warning annotation = %v, want %v; output:\n%s", warned, tc.ok, out)
			}
		})
	}
}

// brewDouble records its arguments and answers the commands of the cask
// step; FAIL names a command that fails.
const brewDouble = `#!/bin/sh
printf '%s\n' "$*" >> "$TRACE"
case "$1" in
  --version) echo "Homebrew 0.0.0" ;;
  tap-new) mkdir -p "$TAPROOT" ;;
  --repository) echo "$TAPROOT" ;;
  style) [ "$FAIL" != style ] ;;
  audit) [ "$FAIL" != audit ] ;;
  *) exit 2 ;;
esac
`

// The cask step runs on the hosted amd64 runner, finds Homebrew under
// HOMEBREW_PREFIX (the place of the hosted ubuntu image) and fails when it is
// not there, runs brew style and the offline brew audit --cask on the
// rendered cask in a throwaway tap, and fails when either fails.
func TestCaskStepAuditsTheRenderedCaskOrFails(t *testing.T) {
	t.Parallel()

	step := snapshotStepByID(t, "cask-audit")
	if step.If != "matrix.arch == 'amd64'" || step.Env["HOMEBREW_PREFIX"] != "/home/linuxbrew/.linuxbrew" || step.Env["HOMEBREW_NO_AUTO_UPDATE"] != "1" {
		t.Fatalf("cask-audit: if = %q, env = %v", step.If, step.Env)
	}

	for _, tc := range []struct {
		name, fail string
		brew, ok   bool
	}{
		{"audited", "", true, true},
		{"no Homebrew", "", false, false},
		{"style fails", "style", true, false},
		{"audit fails", "audit", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prefix := t.TempDir()
			if tc.brew {
				if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(filepath.Join(prefix, "bin", "brew"), []byte(brewDouble), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			tap := filepath.Join(prefix, "tap")
			trace := filepath.Join(prefix, "trace")
			out, err := runSnapshotStep(t, step.Run, caskFixture,
				"HOMEBREW_PREFIX="+prefix, "TRACE="+trace, "TAPROOT="+tap, "FAIL="+tc.fail)

			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok = %v; output:\n%s", err, tc.ok, out)
			}

			if !tc.ok {
				return
			}

			calls, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}

			for _, want := range []string{"style " + filepath.Join(tap, "Casks", "secruna.rb") + "\n", "audit --cask secruna/snapshot/secruna\n"} {
				if !strings.Contains(string(calls), want) {
					t.Errorf("brew was not called with %q; calls:\n%s", want, calls)
				}
			}

			if strings.Contains(string(calls), "--online") {
				t.Errorf("the audit goes online; calls:\n%s", calls)
			}

			if got, err := os.ReadFile(filepath.Join(tap, "Casks", "secruna.rb")); err != nil || string(got) != caskFixture {
				t.Errorf("the tap holds %q (%v), want the rendered cask", got, err)
			}
		})
	}
}
