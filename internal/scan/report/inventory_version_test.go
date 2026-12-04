// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestClientVersion: a client whose version was detected carries version
// and version_source detect_versions; every other client keeps
// not_detected and no version (scan-engine §5, client record).
func TestClientVersion(t *testing.T) {
	t.Parallel()

	got := clients([]ConfigFile{
		{Unit: "local/acme", Client: "claude-code", Scope: "project", Path: ".mcp.json", Version: "2.0.14"},
		{Unit: "local/acme", Client: "cursor", Scope: "project", Path: ".cursor/mcp.json"},
	}, nil)

	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}

	want := `[{"client":"claude-code","scope":"project","unit":"local/acme","config_files":[".mcp.json"],"version":"2.0.14","version_source":"detect_versions","also_read_by":[]},` +
		`{"client":"cursor","scope":"project","unit":"local/acme","config_files":[".cursor/mcp.json"],"version_source":"not_detected","also_read_by":[]}]`
	if diff := cmp.Diff(want, string(data)); diff != "" {
		t.Errorf("clients (-want +got):\n%s", diff)
	}
}
