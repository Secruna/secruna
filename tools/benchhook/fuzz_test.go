// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"testing"
)

// FuzzPayloadInputs: the parsers of operator-supplied bytes (corpus payloads, step lines,
// reports) never panic, a rewritten payload stays valid JSON when its input was, and the
// synthesised Cursor pair is always a JSON object.
func FuzzPayloadInputs(f *testing.F) {
	f.Add([]byte(`{"conversation_id":"c","generation_id":"g","command":"ls","tool_use_id":"t"}`))
	f.Add([]byte(`{"tool_input":"{\"a\":1}","tool_name":"x"}`))
	f.Add([]byte(stepLine(1)))
	f.Add([]byte(`[1,2]`))
	f.Add([]byte{})
	f.Add([]byte("x\n{\"lock_hold_ns\":[1200,3400]}\n"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if out := unique(raw, 7); json.Valid(raw) && !json.Valid(out) {
			t.Fatalf("unique made invalid JSON from %q", raw)
		}

		for _, event := range []string{"beforeShellExecution", "beforeReadFile", "beforeMCPExecution"} {
			var m map[string]any
			if err := json.Unmarshal(cursorPair(raw, event), &m); err != nil {
				t.Fatalf("cursorPair(%q) is not an object: %v", raw, err)
			}
		}

		_, _ = parseSteps(raw)

		if holds, err := parseHolds(raw); err == nil {
			for _, d := range holds {
				if d <= 0 || d > maxHold {
					t.Fatalf("parseHolds(%q) accepted the hold time %v", raw, d)
				}
			}
		}

		var rep report
		if json.Unmarshal(raw, &rep) == nil {
			_ = compareReports(rep, rep, 20, 40*1024)
		}
	})
}
