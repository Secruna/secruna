// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

// TestPAEVectors compares PAE with every vector of sign.jsonl. The ids are listed here, so that an emptied or
// shortened vector file fails instead of passing with nothing compared.
func TestPAEVectors(t *testing.T) {
	lines := bytes.Split(bytes.TrimSpace(readFile(t, "../../testdata/conformance/sign.jsonl")), []byte("\n"))
	var ids []string
	for _, line := range lines[1:] { // the first line is the provenance record
		var v struct {
			ID          string  `json:"id"`
			Origin      string  `json:"origin"`
			PayloadType *string `json:"payloadType"`
			Payload     *string `json:"payload"`
			PAE         string  `json:"pae"`
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if v.PayloadType == nil || v.Payload == nil || v.PAE == "" {
			t.Fatalf("vector %q lacks a member", v.ID)
		}
		ids = append(ids, v.ID)
		t.Run(v.ID, func(t *testing.T) {
			if got := PAE(*v.PayloadType, []byte(*v.Payload)); !bytes.Equal([]byte(v.PAE), got) {
				t.Fatalf("PAE bytes: want %q, got %q", v.PAE, got)
			}
		})
	}
	if want := []string{"PAE-empty", "PAE-json", "PAE-utf8", "PAE-binary"}; !slices.Equal(ids, want) {
		t.Fatalf("vectors compared: %q, want %q", ids, want)
	}
}
