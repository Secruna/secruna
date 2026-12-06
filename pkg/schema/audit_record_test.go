// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"testing"
)

// TestAuditRecordSourceRequired: the published audit record schema accepts the example record, and refuses a
// record whose member source is absent, empty or neither "server" nor "device" (server-observed versus
// device-reported records).
func TestAuditRecordSourceRequired(t *testing.T) {
	t.Parallel()

	example := readFile(t, "../../docs/examples/audit/record.json")
	if err := Validate("audit-v1", example); err != nil {
		t.Fatalf("example record refused: %v", err)
	}

	for name, source := range map[string]any{"absent": nil, "empty": "", "unknown": "client", "not a string": 1, "device": "device"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var record map[string]any
			if err := json.Unmarshal(example, &record); err != nil {
				t.Fatal(err)
			}

			if source == nil {
				delete(record, "source")
			} else {
				record["source"] = source
			}

			doc, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}

			err = Validate("audit-v1", doc)
			if name == "device" {
				if err != nil {
					t.Fatalf("device record refused: %v", err)
				}

				return
			}

			if err == nil {
				t.Fatal("record accepted")
			}
		})
	}
}
