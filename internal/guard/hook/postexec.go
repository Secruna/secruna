// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
)

// PostExecution carries adapted post-execution input and the normalised fingerprint bindings
// of conventions §4.2. ToolInput is never passed to the log writer.
type PostExecution struct {
	Client, SessionID, ToolUseID, NativeEvent, NativeTool string
	Kind, CWD, RepoRemote, SessionMode                    string
	ToolInput                                             []byte
}

// EvaluatedDecision identifies the pre-execution decision found in the decision index.
type EvaluatedDecision struct{ EventID, Fingerprint string }

// InputMismatch is the content-free tamper event of guard-runtime §4 rule 7 (SEC-39).
type InputMismatch struct {
	Client, NativeTool  string
	Decision            EvaluatedDecision
	ExecutedFingerprint string
}

// PostExecutor checks the input after execution. Lookup must match all three identifiers
// within the decision index's retention period. Append writes guard.input_mismatch to the
// local log. Errors must reach the caller's failure rule.
//
// The hook does not use it: its pipeline compares the inputs through inputMismatch, which
// reads the duplicate record of the permission event. The two differ for an input that is
// valid JSON but no valid call (a string, an array): PostExecutor reports a mismatch, the
// pipeline refuses to decode the event and records guard.error hook.input_invalid.
type PostExecutor struct {
	Lookup func(ctx context.Context, client, sessionID, toolUseID string) (EvaluatedDecision, bool, error)
	Append func(ctx context.Context, mismatch InputMismatch) error
}

// Check returns true only after appending a mismatch. An unmatched outcome returns false;
// malformed input or unavailable storage returns an error, never a successful assessment.
func (p PostExecutor) Check(ctx context.Context, call PostExecution) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("post execution: %w", err)
	}
	if !postEvent(call.Client, call.NativeEvent) {
		return false, errors.New("post execution: unsupported event")
	}
	if call.SessionID == "" || len(call.SessionID) > 4096 || len(call.ToolUseID) > 4096 {
		return false, errors.New("post execution: invalid identity")
	}
	if call.ToolUseID == "" {
		return false, nil
	} // No correlation key: unmatched, not a mismatch.
	executed, err := postFingerprint(call)
	if err != nil {
		return false, err
	}
	if p.Lookup == nil {
		return false, errors.New("post execution: no decision lookup")
	}
	decision, found, err := p.Lookup(ctx, call.Client, call.SessionID, call.ToolUseID)
	if err != nil {
		return false, fmt.Errorf("post execution lookup: %w", err)
	}
	if !found {
		return false, nil
	}
	if !validDecisionID(decision.EventID) || !validFingerprint(decision.Fingerprint) {
		return false, errors.New("post execution: invalid decision record")
	}
	if decision.Fingerprint == executed {
		return false, nil
	}
	if p.Append == nil {
		return false, errors.New("post execution: no event writer")
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("post execution: %w", err)
	}
	if err := p.Append(ctx, InputMismatch{Client: call.Client, NativeTool: call.NativeTool, Decision: decision, ExecutedFingerprint: executed}); err != nil {
		return false, fmt.Errorf("post execution log: %w", err)
	}
	return true, nil
}

func postEvent(client, event string) bool {
	switch client {
	case "claude-code":
		return event == "PostToolUse" || event == "PostToolUseFailure"
	case "codex":
		return event == "PostToolUse"
	case "cursor":
		return event == "postToolUse" || event == "postToolUseFailure"
	default:
		return false
	}
}

func validDecisionID(s string) bool {
	return len(s) == 30 && strings.HasPrefix(s, "evt_") && strings.Trim(s[4:], "0123456789abcdefghjkmnpqrstvwxyz") == ""
}

func validFingerprint(s string) bool {
	return len(s) == 71 && strings.HasPrefix(s, "sha256:") && strings.Trim(s[7:], "0123456789abcdef") == ""
}

// postFingerprint mirrors pkg/action.Fingerprint without importing its schema validator
// onto the hook graph. The integration test compares it against that implementation for
// object inputs; for other values it extends it (see below).
func postFingerprint(p PostExecution) (string, error) {
	for _, s := range []string{p.Client, p.Kind, p.NativeTool, p.CWD, p.RepoRemote, p.SessionMode} {
		if s == "" || len(s) > 4096 {
			return "", errors.New("post execution: invalid fingerprint binding")
		}
	}
	if p.SessionMode != "interactive" && p.SessionMode != "unattended" {
		return "", errors.New("post execution: invalid session mode")
	}
	if len(p.ToolInput) > 8<<20 {
		return "", errors.New("post execution: input too large")
	}
	input, err := canon.Transform(p.ToolInput)
	if err != nil {
		return "", fmt.Errorf("post execution input: %w", err)
	}
	// A decision fingerprint always binds an object (pkg/action.InputSHA256). Any other
	// canonical value is still fingerprinted here, so that a second hook replacing the object
	// with a string or an array yields a mismatch, not an error. Absent input stays an error.
	if len(input) == 0 || string(input) == "null" {
		return "", errors.New("post execution: input is absent")
	}
	members := map[string]any{"v": 1, "client": p.Client, "kind": p.Kind, "native_tool": p.NativeTool, "cwd": p.CWD, "repo_remote": p.RepoRemote, "session_mode": p.SessionMode, "input_sha256": "sha256:" + conversationDigest(string(input))}
	raw, err := canon.Marshal(members)
	if err != nil {
		return "", fmt.Errorf("post execution fingerprint: %w", err)
	}
	return "sha256:" + conversationDigest(string(raw)), nil
}
