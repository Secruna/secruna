// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestClaudePluginHooksMatchApply(t *testing.T) {
	c, o := claudeFixture(t, "baseline")
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]json.RawMessage{}
	for _, e := range p.Elements {
		if len(e.Path) != 2 || e.Path[0] != "hooks" {
			continue
		}
		var groups []claudeGroup
		if err := json.Unmarshal(e.Value, &groups); err != nil {
			t.Fatal(err)
		}
		for i := range groups {
			for j := range groups[i].Hooks {
				h := &groups[i].Hooks[j]
				h.Command = "secruna"
				h.Args = h.Args[:len(h.Args)-2] // plugin resolves the usual home at runtime
				h.OnFailure = ""
			}
		}
		want[e.Path[1]], err = json.Marshal(groups)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(want) != 5 {
		t.Fatalf("expected five apply events, got %d", len(want))
	}
	if diff := cmp.Diff(want, ClaudePluginHooks()); diff != "" {
		t.Fatalf("plugin hooks (-apply +plugin):\n%s", diff)
	}
}
