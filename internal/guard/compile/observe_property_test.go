// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"testing"

	"github.com/secruna/secruna/pkg/policy"
)

func TestObserveClaudeProperty(t *testing.T) {
	for _, template := range []string{"baseline", "strict", "unattended"} {
		for _, scope := range []string{"user", "project", "system"} {
			t.Run(template+"/"+scope, func(t *testing.T) {
				c, o := claudeFixture(t, template)
				c.PolicyMode = policy.ModeObserve
				c.Native.LockBypassModes = true
				c.Native.ManagedHooksOnly = true
				o.Scope = scope
				if scope == "system" {
					o.StateHome = "/var/db/secruna"
				}
				p, err := ClaudeCode(c, o)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Elements) != 5 {
					t.Fatal("expected five hook events")
				}
				for _, e := range p.Elements {
					if e.Path[0] != "hooks" || bytes.Contains(e.Value, []byte("onFailure")) {
						t.Fatal("observe writes native or failure setting", e)
					}
				}
			})
		}
	}
}
