// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"os"
	"testing"
)

// argvVector is one line of testdata/conformance/selfprotect/argv.jsonl.
type argvVector struct {
	ID      string `json:"id"`
	Why     string `json:"why"`
	OS      string `json:"os"`      // empty is linux
	Dialect string `json:"dialect"` // empty is posix
	Cmd     string `json:"cmd"`
	Expect  struct {
		Decision string `json:"decision"`
		RuleID   string `json:"rule_id"`
	} `json:"expect"`
}

func argvVectors(t *testing.T) []argvVector {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/conformance/selfprotect/argv.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []argvVector
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte(`{"provenance"`)) || len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v argvVector
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		out = append(out, v)
	}
	if len(out) < 15 {
		t.Fatalf("%d vectors, want at least 15", len(out))
	}
	return out
}

// TestArgvVectors is acceptance criterion 1 (SEC-26, SG-2): a state-changing Guard command is
// blocked by builtin/guard-commands under any program name, behind env and shell wrappers, and
// guard status is not matched by that rule.
func TestArgvVectors(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, v := range argvVectors(t) {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			d, _ := ev.shell(t, cmp.Or(v.OS, "linux"), cmp.Or(v.Dialect, "posix"), "interactive", v.Cmd)
			if d.Decision != v.Expect.Decision || v.Expect.RuleID != "" && d.RuleID != v.Expect.RuleID {
				t.Errorf("%q: %s by %s, want %s by %q", v.Cmd, d.Decision, d.RuleID, v.Expect.Decision, v.Expect.RuleID)
			}
			if v.Expect.RuleID != "builtin/guard-commands" && d.RuleID == "builtin/guard-commands" {
				t.Errorf("%q: matched by builtin/guard-commands", v.Cmd)
			}
		})
	}
}
