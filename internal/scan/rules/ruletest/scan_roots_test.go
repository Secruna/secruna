// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
)

func TestUserRowsFixtureRoots(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ os, app string }{
		{"linux", ".config/"}, {"darwin", "Library/Application Support/"}, {"windows", "AppData/Roaming/"},
	} {
		t.Run(tc.os, func(t *testing.T) {
			rows := userRows(tc.os, false)
			for _, path := range []string{".copilot/mcp-config.json", tc.app + "Code/User/mcp.json", tc.app + "Code/User/profiles/*/mcp.json"} {
				if !slices.ContainsFunc(rows, func(r discover.Row) bool { return r.Path.For(tc.os) == path }) {
					t.Errorf("missing fixture row %s", path)
				}
			}
			for _, r := range rows {
				p := r.Path.For(tc.os)
				if r.Base != discover.BaseRepo || strings.HasPrefix(p, "/") || r.NotRead != "" {
					t.Errorf("row not confined to fixture: %s", p)
				}
				if strings.HasPrefix(p, ".copilot/") && (strings.Contains(p, "mcp-secrets") || strings.Contains(p, "mcp-oauth-config") || p == ".copilot/config.json") {
					t.Errorf("unread path included: %s", p)
				}
			}
		})
	}
}
