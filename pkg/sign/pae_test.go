// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPAEVectors(t *testing.T) {
	lines := bytes.Split(bytes.TrimSpace(readFile(t, "../../testdata/conformance/sign.jsonl")), []byte("\n"))
	for _, line := range lines[1:] {
		var v struct{ ID, PayloadType, Payload, PAE string }
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatal(err)
		}
		t.Run(v.ID, func(t *testing.T) {
			if got := PAE(v.PayloadType, []byte(v.Payload)); !bytes.Equal([]byte(v.PAE), got) {
				t.Fatalf("PAE bytes: want %q, got %q", v.PAE, got)
			}
		})
	}
}
