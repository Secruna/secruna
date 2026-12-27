// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// pluginHooks is the registration file of the packaged secruna-guard plugin.
const pluginHooks = "../../../integrations/claude-plugin-guard/hooks/hooks.json"

// registeredHook is one command registration: a program and its arguments, run without a shell.
type registeredHook struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// pluginRegistration is the packaged plugin's only registration for event.
func pluginRegistration(t *testing.T, event string) registeredHook {
	t.Helper()
	raw, err := os.ReadFile(pluginHooks)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hooks map[string][]struct {
			Hooks []registeredHook `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	groups := doc.Hooks[event]
	if len(groups) != 1 || len(groups[0].Hooks) != 1 {
		t.Fatalf("%s: %d groups, want one with one hook", event, len(groups))
	}
	h := groups[0].Hooks[0]
	if h.Command != "secruna" {
		t.Fatalf("%s runs %q, want secruna from PATH", event, h.Command)
	}
	return h
}

// hookAnswer is what one registration returned to the client.
type hookAnswer struct {
	exit   int
	stdout string
}

// deliver runs h as the client does: the payload on standard input, the program looked up on
// PATH, where the directory of the built binary comes first.
func (in *install) deliver(t *testing.T, h registeredHook, s scenario, payload []byte) (hookAnswer, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", `exec "$0" "$@"`, h.Command}, h.Args...)...)
	cmd.Dir = in.repo
	cmd.Env = append(in.env(cmd.Environ(), s), "PATH="+filepath.Dir(in.hookBin)+":/usr/bin:/bin")
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		return hookAnswer{}, err
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 && code != 2 {
		return hookAnswer{}, fmt.Errorf("exit %d: %.300s", code, stderr.String())
	}
	return hookAnswer{exit: cmd.ProcessState.ExitCode(), stdout: stdout.String()}, nil
}

// decisions counts the guard.decision events of the call.
func (in *install) decisions(t *testing.T) (n int, decision string) {
	t.Helper()
	events, logErr := in.events(t)
	if logErr != "" {
		t.Fatal(logErr)
	}
	for _, e := range events {
		if str(e, "type") == "guard.decision" && str(e, "tool_use_id") == "toolu_"+in.token {
			n, decision = n+1, str(e, "decision")
		}
	}
	return n, decision
}

// TestPluginRegistrationWithoutHomeBlocks pins a known defect of the package: its registrations
// carry no --home, which the hook requires, so the plugin blocks every tool call (exit 2) in
// both modes and writes no event. The same registration completed with --home answers.
func TestPluginRegistrationWithoutHomeBlocks(t *testing.T) {
	bin, enforce, claude := secrunaBinary(t), baselineEnforce(t), clientSpecs()[0]
	observe := bytes.Replace(enforce, []byte("\nmode: enforce\n"), []byte("\nmode: observe\n"), 1)
	plugin, s := pluginRegistration(t, claude.event), scenarios()[0]
	if slices.Contains(plugin.Args, "--home") {
		t.Fatal("the plugin names a home now: replace this test and drop withHome below")
	}
	for name, policy := range map[string][]byte{"enforce": enforce, "observe": observe} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, claude, bin, bin, policy)
			payload := recordedPayload(t, in, s)
			got, err := in.deliver(t, plugin, s, payload)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := in.decisions(t); got.exit != 2 || n != 0 {
				t.Errorf("without --home: exit %d and %d events, want exit 2 and none", got.exit, n)
			}
			if got, err = in.deliver(t, plugin.withHome(in.home), s, payload); err != nil {
				t.Fatal(err)
			}
			if n, _ := in.decisions(t); got.exit != 0 || n != 1 {
				t.Errorf("with --home: exit %d and %d events, want exit 0 and one", got.exit, n)
			}
		})
	}
}

// withHome is h with the state directory the hook requires.
func (h registeredHook) withHome(home string) registeredHook {
	h.Args = append(slices.Clone(h.Args), "--home", home)
	return h
}

// TestDoubleRegistrationOneEventPerCall: the plugin's registration, completed with the --home it
// lacks today, and the one of a user-scope apply receive the same call. The call yields one
// guard.decision event and the client gets the same answer twice, whichever registration runs
// first and when both run at once. The payloads are the recorded templates; no Claude Code
// session runs here.
func TestDoubleRegistrationOneEventPerCall(t *testing.T) {
	bin, policy, claude := secrunaBinary(t), baselineEnforce(t), clientSpecs()[0]
	plugin := pluginRegistration(t, claude.event)
	registrations := func(in *install) []registeredHook {
		return []registeredHook{plugin.withHome(in.home), registeredHook{Command: in.hookBin, Args: plugin.Args}.withHome(in.home)}
	}
	for _, s := range scenarios() {
		if s.want.decision == "" {
			continue // a crashed or missing hook writes no decision
		}
		for _, order := range []string{"plugin first", "apply first", "at once"} {
			t.Run(s.id+"/"+order, func(t *testing.T) {
				t.Parallel()
				in := newInstall(t, claude, bin, bin, policy)
				payload, hooks := recordedPayload(t, in, s), registrations(in)
				if order == "apply first" {
					slices.Reverse(hooks)
				}
				answers, errs := make([]hookAnswer, len(hooks)), make([]error, len(hooks))
				var wg sync.WaitGroup
				for i, h := range hooks {
					wg.Go(func() { answers[i], errs[i] = in.deliver(t, h, s, payload) })
					if order != "at once" {
						wg.Wait()
					}
				}
				wg.Wait()
				if err := errors.Join(errs...); err != nil {
					t.Fatal(err)
				}
				if answers[0] != answers[1] {
					t.Errorf("the registrations answered differently: %+v and %+v", answers[0], answers[1])
				}
				if n, decision := in.decisions(t); n != 1 || decision != s.want.decision {
					t.Errorf("%d guard.decision events, the last %q; want 1 %q", n, decision, s.want.decision)
				}
			})
		}
	}

	// The test of the test: without the duplicate record the second run is a second event.
	t.Run("negative control", func(t *testing.T) {
		t.Parallel()
		in, s := newInstall(t, claude, bin, bin, policy), scenarios()[0]
		payload := recordedPayload(t, in, s)
		for _, h := range registrations(in) {
			if _, err := in.deliver(t, h, s, payload); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(in.home, "state", "dedup")); err != nil {
				t.Fatal(err)
			}
		}
		if n, _ := in.decisions(t); n != 2 {
			t.Errorf("%d guard.decision events without the duplicate record, want 2", n)
		}
	})
}

// TestPluginWithoutBinaryDoesNotBlock: with no secruna on PATH the plugin's hook cannot start.
// The exit code is not the blocking code 2, and the packaged registrations carry no fail-closed
// option, so nothing asks the client to refuse the call (the stated limit of the plugin).
func TestPluginWithoutBinaryDoesNotBlock(t *testing.T) {
	raw, err := os.ReadFile(pluginHooks)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "onFailure") {
		t.Error("the plugin registers onFailure, which a plugin cannot rely on")
	}
	h := pluginRegistration(t, "PreToolUse")
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", `exec "$0" "$@"`, h.Command}, h.Args...)...)
	cmd.Env = []string{"PATH=" + t.TempDir()}
	if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == 2 {
		t.Errorf("missing binary: %v, want a failure that is not exit 2", err)
	}
}
