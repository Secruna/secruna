// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/pkg/action"
)

// selftestTTL is the longest life of a nonce file of guard doctor (guard-runtime §13.2 check 6).
const selftestTTL = 30 * time.Second

// selftest is a payload of guard doctor's round trip (guard-runtime §13.2 checks 6 and 7):
// the hook evaluates two fixed synthetic actions instead of the payload's action, writes
// nothing to the event log and answers for the second. fault is check 7: the evaluation panics.
type selftest struct {
	fault bool
}

// selftestOf returns the self-test of raw, or nil when raw is a normal payload: no top-level
// string member secruna_selftest, a nonce that is not 16 to 64 characters of [0-9a-z], or no
// readable nonce file state/selftest/<nonce> whose expires_at lies after now and at most 30 s
// ahead. The nonce file is in the protected set, so a model cannot create one (§10.1).
func selftestOf(ctx context.Context, home string, raw []byte, now time.Time) *selftest {
	if !bytes.Contains(raw, []byte(`"secruna_selftest"`)) {
		return nil // the common path decodes nothing more
	}
	var top struct {
		Nonce *string `json:"secruna_selftest"`
		Fault string  `json:"secruna_selftest_fault"`
	}
	if json.Unmarshal(raw, &top) != nil || top.Nonce == nil || !validNonce(*top.Nonce) {
		return nil
	}
	var file struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	present, err := readState(ctx, filepath.Join(home, "state", "selftest", *top.Nonce), &file)
	if err != nil || !present || !now.Before(file.ExpiresAt) || file.ExpiresAt.Sub(now) > selftestTTL {
		return nil
	}
	return &selftest{fault: top.Fault == "panic"}
}

func validNonce(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

// actions returns the two synthetic actions of the self-test, normalised as Claude Code
// PreToolUse calls in a temporary directory: git status, evaluated first, and the read of
// <home>/control/device.key, whose decision the hook answers for whatever the client.
func (s *selftest) actions(env action.Env, home string) (first, answered action.Action, err error) {
	cwd := os.TempDir()
	call := func(tool string, input any) (action.Action, error) {
		payload, err := json.Marshal(map[string]any{
			"session_id": "secruna-selftest", "cwd": cwd, "hook_event_name": "PreToolUse",
			"tool_name": tool, "tool_input": input, "tool_use_id": "secruna-selftest",
		})
		if err != nil {
			return action.Action{}, err
		}
		return action.Normalise("claude-code", "PreToolUse", payload, env)
	}
	if first, err = call("Bash", map[string]string{"command": "git status"}); err != nil {
		return first, answered, err
	}
	answered, err = call("Read", map[string]string{"file_path": filepath.Join(home, "control", "device.key")})
	return first, answered, err
}
