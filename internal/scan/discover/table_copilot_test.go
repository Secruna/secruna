// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"strings"
	"testing"
)

func TestVSCodeUserMCPProducers(t *testing.T) {
	t.Parallel()
	count := 0
	for _, r := range Table() {
		if r.Client != "vscode" || r.Base != BaseAppConfig {
			continue
		}
		count++
		want := []string{"file", "settings", "hook", "permission_rule", "command"}
		if strings.HasSuffix(r.Path.Linux, "/mcp.json") {
			want = []string{"file", "mcp_server", "command"}
		}
		eq(t, r.Path.Linux, r.Nodes, want)
	}
	eq(t, "user and profile rows in both variants", count, 8)
}
