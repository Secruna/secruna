// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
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
}

func TestInputMismatchToolNameLimit(t *testing.T) {
	p := schema.InputMismatch{DecisionEventID: testEnv(Minimal, "").ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")}
	rec, err := NewInputMismatch(testEnv(Minimal, ""), "claude-code", strings.Repeat("x", 300), p)
	if err != nil {
		t.Fatal(err)
	}
	_ = sealed(t, rec)
}
