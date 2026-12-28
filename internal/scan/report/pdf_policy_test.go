// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// TestPDFPolicyIntrospectedTools checks the saved annotations, including absent
// and malformed hints, against the same starter generator used outside the PDF.
func TestPDFPolicyIntrospectedTools(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, annotations string
		auto, invalid     bool
	}{
		{"read only", `{"readOnlyHint":true,"destructiveHint":false}`, true, false},
		{"destructive", `{"readOnlyHint":true,"destructiveHint":true}`, false, false},
		{"writes", `{"readOnlyHint":false,"destructiveHint":false}`, false, false},
		{"absent", `{}`, false, false},
		{"missing destructive", `{"readOnlyHint":true}`, false, false},
		{"missing read only", `{"destructiveHint":false}`, false, false},
		{"null hints", `{"readOnlyHint":null,"destructiveHint":null}`, false, false},
		{"unknown hints", `{"read_only":true,"destructive":false}`, false, false},
		{"string hint", `{"readOnlyHint":"true","destructiveHint":false}`, false, true},
		{"numeric hint", `{"readOnlyHint":true,"destructiveHint":0}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, server := pdfToolResult(t, tc.annotations, false)
			data, err := report.PDFData(res, pdfOptions())
			if tc.invalid {
				if !errors.Is(err, report.ErrInvalid) || len(data) != 0 {
					t.Fatalf("malformed hints: error %v, data bytes %d", err, len(data))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var hints struct {
				ReadOnly    *bool `json:"readOnlyHint"`
				Destructive *bool `json:"destructiveHint"`
			}
			if err := json.Unmarshal([]byte(tc.annotations), &hints); err != nil {
				t.Fatal(err)
			}
			want, err := report.EmitPolicy(report.EmitPolicyInput{
				Version: "0.1.0", ScanDate: "1970-01-01", Servers: []report.MCPServerRecord{server},
				Tools: []report.IntrospectedTool{{
					Server: server.Name, LaunchID: server.LaunchID,
					Name: "list_items", ReadOnlyHint: hints.ReadOnly, DestructiveHint: hints.Destructive,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			got := decodePDFData(t, data).Policy
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("starter policy differs (-want +got):\n%s", diff)
			}
			if strings.Contains(got, `"list_items": auto`) != tc.auto {
				t.Errorf("read-only tool auto decision: want %t", tc.auto)
			}
		})
	}
}

// TestPDFPolicyToolIdentity keeps annotations bound to the identity that supplied
// them, rather than a different server with the same name and higher precedence.
func TestPDFPolicyToolIdentity(t *testing.T) {
	t.Parallel()
	res, _ := pdfToolResult(t, `{"readOnlyHint":true,"destructiveHint":false}`, true)
	data, err := report.PDFData(res, pdfOptions())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(decodePDFData(t, data).Policy, `"list_items": auto`) {
		t.Fatal("tool annotations from another launch identity produced auto")
	}
	opts := pdfOptions()
	opts.Policy = []byte("version: 1\nname: own-policy\nmode: observe\n")
	data, err = report.PDFData(res, opts)
	if err != nil || decodePDFData(t, data).Policy != string(opts.Policy) {
		t.Fatalf("explicit policy was not preserved: %v", err)
	}
}

func pdfToolResult(t *testing.T, annotations string, shadow bool) (schema.Result, report.MCPServerRecord) {
	t.Helper()
	res := readPDFResult(t)
	var inv map[string]json.RawMessage
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}
	var servers []map[string]json.RawMessage
	if err := json.Unmarshal(inv["mcp_servers"], &servers); err != nil {
		t.Fatal(err)
	}
	server := servers[0]
	server["scope"] = json.RawMessage(`"user"`)
	var record report.MCPServerRecord
	raw, err := json.Marshal(server)
	if err != nil || json.Unmarshal(raw, &record) != nil {
		t.Fatal("cannot decode the fixture server")
	}
	server["tools"] = json.RawMessage(`[{"name":"list_items","tool_hash":"st1:` + strings.Repeat("a", 64) + `","annotations":` + annotations + `}]`)
	servers = []map[string]json.RawMessage{server}
	if shadow {
		var winner map[string]json.RawMessage
		if err := json.Unmarshal(raw, &winner); err != nil {
			t.Fatal(err)
		}
		winner["scope"] = json.RawMessage(`"local"`)
		winner["launch_id"] = json.RawMessage(`"sl1:` + strings.Repeat("b", 26) + `"`)
		servers = append(servers, winner)
	}
	inv["mcp_servers"], err = json.Marshal(servers)
	if err != nil {
		t.Fatal(err)
	}
	res.Inventory, err = json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	res, err = report.ReadResult(raw)
	if err != nil {
		t.Fatalf("introspected fixture does not validate: %v", err)
	}
	return res, record
}
