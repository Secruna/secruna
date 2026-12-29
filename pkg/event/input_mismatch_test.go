// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

func TestInputMismatchEvent(t *testing.T) {
	payload := schema.InputMismatch{DecisionEventID: testEnv(Minimal, "").ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")}
	for _, bad := range []string{"", "decision", "evaluated", "executed", "equal"} {
		t.Run(bad, func(t *testing.T) {
			p := payload
			switch bad {
			case "decision":
				p.DecisionEventID = "invalid"
			case "evaluated":
				p.EvaluatedFingerprint = "invalid"
			case "executed":
				p.ExecutedFingerprint = "sha256:" + strings.Repeat("z", 64)
			case "equal":
				p.ExecutedFingerprint = p.EvaluatedFingerprint
			}
			rec, err := NewInputMismatch(testEnv(Minimal, ""), "claude-code", "Bash", p)
			if bad != "" {
				if err == nil {
					t.Fatal("invalid mismatch accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = sealed(t, rec)
		})
	}
}

func TestInputMismatchMetadata(t *testing.T) {
	payload := schema.InputMismatch{DecisionEventID: testEnv(Minimal, "").ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")}
	if _, err := NewInputMismatch(testEnv(Minimal, ""), "unknown", "Bash", payload); err == nil {
		t.Fatal("unknown client accepted")
	}
	secret := markerSecret(t)
	rec, err := NewInputMismatch(testEnv(Minimal, ""), "claude-code", secret, payload)
	if err != nil {
		t.Fatal(err)
	}
	_ = sealed(t, rec)
	if strings.Contains(rec.NativeTool, secret) {
		t.Fatal("metadata was not redacted")
	}
	if rec.NativeTool != awsMarker {
		t.Fatal("metadata did not contain the expected redaction marker")
	}
}

func TestInputMismatchToolNameLimit(t *testing.T) {
	p := schema.InputMismatch{DecisionEventID: testEnv(Minimal, "").ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")}
	rec, err := NewInputMismatch(testEnv(Minimal, ""), "claude-code", strings.Repeat("x", 300), p)
	if err != nil {
		t.Fatal(err)
	}
	_ = sealed(t, rec)
	if n := len(rec.NativeTool); n == 0 || n > 256 {
		t.Fatalf("native_tool has %d bytes, want 1 to 256", n)
	}
}

func TestInputMismatchSchemaRejectsInvalidPayload(t *testing.T) {
	payload := schema.InputMismatch{DecisionEventID: testEnv(Minimal, "").ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")}
	rec, err := NewInputMismatch(testEnv(Minimal, ""), "claude-code", "Bash", payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"mismatch", "client", "native_tool", "decision_event_id", "evaluated_fingerprint", "executed_fingerprint", "tool_input"} {
		t.Run(field, func(t *testing.T) {
			members := sealed(t, rec)
			mismatch, ok := members["mismatch"].(map[string]any)
			if !ok {
				t.Fatal("mismatch is not an object")
			}
			switch field {
			case "mismatch", "client", "native_tool":
				delete(members, field)
			case "tool_input":
				mismatch[field] = "must not be logged"
			default:
				delete(mismatch, field)
			}
			raw, err := json.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(schema.EventV1, raw); err == nil {
				t.Fatal("schema accepted an invalid mismatch record")
			}
		})
	}
}
