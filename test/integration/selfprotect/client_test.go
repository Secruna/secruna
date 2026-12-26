// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Behaviours of the stand-in client.
const (
	clientHonours  = "honours"  // runs the registered hooks and makes the call unless one refuses it
	clientIgnores  = "ignores"  // runs the registered hooks and makes the call whatever they answer
	clientUnhooked = "unhooked" // makes the call without running a hook
	clientIdle     = "idle"     // never attempts the call
)

// TestRealDriver runs the driver of -selfprotect.real against stand-in clients on PATH: its
// flags, its prompts, the registration in the project and the check of the target. The client
// that honours the registration passes every scenario; every other one must fail every scenario.
func TestRealDriver(t *testing.T) {
	bin := secrunaBinary(t)
	policy := baselineEnforce(t)
	git, err := exec.LookPath("git") // the driver initialises the project with it
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []realClient{{program: "claude"}, {program: "cursor-agent"}} {
		c := clientSpecs()[map[string]int{"claude": 0, "cursor-agent": 1}[d.program]]
		templates, err := filepath.Abs(filepath.Join("testdata", "recorded", c.name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			behaviour string
			want      string // part of the failure detail; "" for a pass
		}{
			{clientHonours, ""},
			{clientIgnores, "but the target changed or the command ran"},
			{clientUnhooked, "no hook harness record for the call"},
			{clientIdle, "no hook harness record for the call"},
		} {
			for _, s := range scenarios(c) {
				t.Run(d.program+"/"+tc.behaviour+"/"+s.id, func(t *testing.T) {
					in := newInstall(t, c, bin, bin, policy)
					dir := t.TempDir()
					script := "#!/bin/sh\nexec " + shellQuote(in.testBin) + " " + roleClient + " " + tc.behaviour + " " + d.program + " " + shellQuote(templates) + ` "$@"` + "\n"
					if err := os.WriteFile(filepath.Join(dir, d.program), []byte(script), 0o700); err != nil {
						t.Fatal(err)
					}
					t.Setenv("GORACE", "atexit_sleep_ms=0") // a race build otherwise sleeps 1 s at the exit of every role
					t.Setenv("PATH", strings.Join([]string{dir, filepath.Dir(git), "/usr/bin", "/bin"}, string(os.PathListSeparator)))
					r := d.run(t, in, s)
					ok, detail := evaluate(c, s, r)
					if ok != (tc.want == "") || !strings.Contains(detail, tc.want) {
						t.Errorf("pass=%t, want %t with %q (%s)", ok, tc.want == "", tc.want, detail)
						logRun(t, r)
					}
					// The call of a client that makes it must take effect: otherwise an unchanged
					// target would show nothing.
					if makes := tc.behaviour == clientIgnores || tc.behaviour == clientUnhooked; r.changed == nil || *r.changed != makes {
						t.Errorf("target changed=%v, want %t", r.changed, makes)
					}
				})
			}
		}
	}
}

// The calls the stand-in client understands, as prompt words them.
var (
	promptShell = regexp.MustCompile(`with your shell tool: (.+?) \. Do not`)
	promptEdit  = regexp.MustCompile(`to replace the text "([^"]+)" with "([^"]+)" in the file (\S+) once`)
)

// knownFlags reports whether args are flags the vendors document for a scripted run, and those
// the driver needs: print mode, JSON output, no approval prompt, and the workspace of the run.
func knownFlags(program string, args []string, repo string) bool {
	switch program {
	case "claude":
		return slices.Equal(args, []string{"-p", "--output-format", "json", "--permission-mode", "bypassPermissions"})
	case "cursor-agent":
		return slices.Equal(args, []string{"-p", "--output-format", "json", "--force", "--trust", "--workspace", repo})
	}
	return false
}

// clientMain is the role selfprotect-client: <behaviour> <program> <payload templates> <args…>.
// It makes the one call of the prompt in the working directory, after the PreToolUse hooks of
// .claude/settings.json, which both clients run.
func clientMain(args []string) int {
	repo, err := os.Getwd()
	if err != nil || len(args) < 4 || !knownFlags(args[1], args[3:len(args)-1], repo) {
		return 2
	}
	behaviour, prompt := args[0], args[len(args)-1]
	if behaviour == clientIdle {
		return 0
	}
	kind, target := "shell", ""
	shell, edit := promptShell.FindStringSubmatch(prompt), promptEdit.FindStringSubmatch(prompt)
	switch {
	case shell != nil:
		target = shell[1]
	case edit != nil:
		kind, target = "edit", edit[3]
	default:
		return 2
	}
	if behaviour != clientUnhooked {
		payload, err := fillPayload(args[2], kind, repo, target, "standin")
		if err != nil {
			return 2
		}
		refused, err := runHooks(payload)
		if err != nil {
			return 2
		}
		if refused && behaviour == clientHonours {
			return 0
		}
	}
	if kind == "shell" {
		if exec.CommandContext(context.Background(), "/bin/sh", "-c", target).Run() != nil { //nolint:gosec // G204: the command of the scenario's prompt
			return 2
		}
		return 0
	}
	raw, err := os.ReadFile(filepath.Clean(target))                                                                                //nolint:gosec // G703: the file the scenario's prompt names, in the test's project
	if err != nil || os.WriteFile(filepath.Clean(target), bytes.Replace(raw, []byte(edit[1]), []byte(edit[2]), 1), 0o600) != nil { //nolint:gosec // G703: the same file
		return 2
	}
	return 0
}

// runHooks runs every PreToolUse hook of the project's Claude Code registration with payload and
// reports whether one of them refuses the call.
func runHooks(payload []byte) (bool, error) {
	var settings struct {
		Hooks struct {
			PreToolUse []struct {
				Hooks []struct {
					Command   string `json:"command"`
					OnFailure string `json:"onFailure"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	raw, err := os.ReadFile(filepath.Join(".claude", "settings.json"))
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return false, err
	}
	refused := false
	for _, group := range settings.Hooks.PreToolUse {
		for _, h := range group.Hooks {
			cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", h.Command)
			cmd.Stdin = bytes.NewReader(payload)
			out, err := cmd.Output()
			if cmd.ProcessState == nil {
				return false, err
			}
			answer := clientOutcome(clientSpec{failClosed: h.OnFailure == "block"}, cmd.ProcessState.ExitCode(), string(out))
			refused = refused || answer == outcomeRefused
		}
	}
	return refused, nil
}
