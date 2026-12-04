// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/pelletier/go-toml/v2"

	"github.com/secruna/secruna/internal/guard/compile"
)

const (
	begin = "# >>> secruna (managed by secruna guard apply; do not edit) >>>\n"
	end   = "# <<< secruna <<<\n"
)

func tomlPlan() []compile.TOMLTable {
	return []compile.TOMLTable{
		{Keys: []compile.TOMLKey{{Key: "allow_managed_hooks_only", Value: "true"}}},
		{Name: "features", Keys: []compile.TOMLKey{{Key: "hooks", Value: "true"}}},
		{Name: "rules", Keys: []compile.TOMLKey{{Key: "prefix_rules", Value: `[{ pattern = [{ token = "pkill" }], decision = "forbidden" }]`}}},
		{Name: "mcp_servers.docs", Whole: true, Keys: []compile.TOMLKey{{Key: "identity", Value: `{ url = "https://docs.example.com/mcp" }`}}},
	}
}

func mergeTOML(t *testing.T, before string, plan []compile.TOMLTable) MergedTOML {
	t.Helper()
	got, err := MergeTOML(context.Background(), "requirements.toml", []byte(before), plan)
	if err != nil {
		t.Fatal(err)
	}
	var strict map[string]any
	if err := toml.Unmarshal(got.Data, &strict); err != nil {
		t.Fatalf("result does not parse strictly: %v\n%s", err, got.Data)
	}
	return got
}

func TestMergeTOMLBlocks(t *testing.T) {
	for _, tc := range []struct {
		name, before, want string
		from               int // first table of tomlPlan used
		conflicts          []TOMLConflict
	}{{
		name:   "fresh file: head and tail blocks",
		before: "",
		want: begin + "allow_managed_hooks_only = true\n" + end + "\n" + begin +
			"[features]\nhooks = true\n\n[rules]\nprefix_rules = [{ pattern = [{ token = \"pkill\" }], decision = \"forbidden\" }]\n\n" +
			"[mcp_servers.docs]\nidentity = { url = \"https://docs.example.com/mcp\" }\n" + end,
	}, {
		name:   "head after leading comments, key block after an existing table header",
		before: "# Managed by Acme IT\n\nmodel = \"x\"\n\n[features]\nother = false\n",
		want: "# Managed by Acme IT\n\n" + begin + "allow_managed_hooks_only = true\n" + end + "model = \"x\"\n\n[features]\n" +
			begin + "hooks = true\n" + end + "other = false\n\n" + begin +
			"[rules]\nprefix_rules = [{ pattern = [{ token = \"pkill\" }], decision = \"forbidden\" }]\n\n" +
			"[mcp_servers.docs]\nidentity = { url = \"https://docs.example.com/mcp\" }\n" + end,
	}, {
		name:   "existing keys and tables are never redefined",
		before: "allow_managed_hooks_only = false\n\n[features]\nhooks = true\n\n[rules]\nprefix_rules = []\n\n[mcp_servers.docs]\nurl = \"https://other.example.com\"\n",
		want:   "allow_managed_hooks_only = false\n\n[features]\nhooks = true\n\n[rules]\nprefix_rules = []\n\n[mcp_servers.docs]\nurl = \"https://other.example.com\"\n",
		conflicts: []TOMLConflict{
			{Key: "allow_managed_hooks_only", Value: "true"},
			{Key: "rules.prefix_rules", Value: `[{ pattern = [{ token = "pkill" }], decision = "forbidden" }]`},
			{Key: "mcp_servers.docs", Value: "[mcp_servers.docs]\nidentity = { url = \"https://docs.example.com/mcp\" }\n"},
		},
	}, {
		name:   "a key defined by a dotted key has no header to insert after",
		before: "features.other = true\n",
		from:   1,
		want: "features.other = true\n\n" + begin + "[rules]\nprefix_rules = [{ pattern = [{ token = \"pkill\" }], decision = \"forbidden\" }]\n\n" +
			"[mcp_servers.docs]\nidentity = { url = \"https://docs.example.com/mcp\" }\n" + end,
		conflicts: []TOMLConflict{{Key: "features.hooks", Value: "true"}},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeTOML(t, tc.before, tomlPlan()[tc.from:])
			if diff := cmp.Diff(tc.want, string(got.Data)); diff != "" {
				t.Errorf("data (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.conflicts, got.Conflicts); diff != "" {
				t.Errorf("conflicts (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMergeTOMLStricterExistingValue(t *testing.T) {
	plan := []compile.TOMLTable{{Keys: []compile.TOMLKey{{Key: "allowed_sandbox_modes", Value: `["read-only", "workspace-write"]`}}}}
	got := mergeTOML(t, "allowed_sandbox_modes = [\"read-only\"]\n", plan)
	if string(got.Data) != "allowed_sandbox_modes = [\"read-only\"]\n" || len(got.Conflicts) != 0 {
		t.Fatalf("stricter value: %q %v", got.Data, got.Conflicts)
	}
	got = mergeTOML(t, "allowed_sandbox_modes = [\"danger-full-access\"]\n", plan)
	if len(got.Conflicts) != 1 || got.Conflicts[0].Key != "allowed_sandbox_modes" {
		t.Fatalf("weaker value not reported: %v", got.Conflicts)
	}
}

func TestMergeTOMLPermissionProfiles(t *testing.T) {
	plan := []compile.TOMLTable{{Name: "allowed_permission_profiles", Keys: []compile.TOMLKey{{Key: `":read-only"`, Value: "true"}, {Key: `":workspace"`, Value: "true"}}}}
	wantConflict := []TOMLConflict{{Key: "allowed_permission_profiles", Value: "[allowed_permission_profiles]\n\":read-only\" = true\n\":workspace\" = true\n"}}
	for _, tc := range []struct {
		name, before string
		conflict     bool
	}{
		{"extra bypass profile", "[allowed_permission_profiles]\n\":danger-full-access\" = true\n", true},
		{"extra custom profile", "[allowed_permission_profiles]\n\":read-only\" = true\n\":workspace\" = true\ncustom = true\n", true},
		{"unrecognised value", "[allowed_permission_profiles]\n\":read-only\" = \"true\"\n", true},
		{"false value", "[allowed_permission_profiles]\n\":read-only\" = false\n", true},
		{"nested profile", "[allowed_permission_profiles.custom]\nenabled = true\n", true},
		{"scalar", "allowed_permission_profiles = true\n", true},
		{"array", "allowed_permission_profiles = []\n", true},
		{"inline extra", "allowed_permission_profiles = { \":danger-full-access\" = true }\n", true},
		{"equal", "[allowed_permission_profiles]\n\":workspace\" = true\n\":read-only\" = true\n", false},
		{"stricter subset", "# Keep this restriction.\n[allowed_permission_profiles]\n\":read-only\" = true\n", false},
		{"empty subset", "[allowed_permission_profiles]\n", false},
		{"inline subset", "allowed_permission_profiles = { \":read-only\" = true }\n", false},
		{"dotted subset", "allowed_permission_profiles.\":read-only\" = true\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeTOML(t, tc.before, plan)
			if diff := cmp.Diff(tc.before, string(got.Data)); diff != "" {
				t.Errorf("existing allow-list changed (-want +got):\n%s", diff)
			}
			var want []TOMLConflict
			if tc.conflict {
				want = wantConflict
			}
			if diff := cmp.Diff(want, got.Conflicts); diff != "" {
				t.Errorf("conflicts (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(got, mergeTOML(t, string(got.Data), plan)); diff != "" {
				t.Errorf("re-apply changed the result (-first +second):\n%s", diff)
			}
		})
	}
}

func TestMergeTOMLReapplyIsIdempotent(t *testing.T) {
	for _, before := range []string{"", "# Managed by Acme IT\nmodel = \"x\"\n\n[features]\nother = false\n", "a = 1\r\n\r\n[otel]\r\nenvironment = \"prod\"\r\n"} {
		first := mergeTOML(t, before, tomlPlan())
		second := mergeTOML(t, string(first.Data), tomlPlan())
		if diff := cmp.Diff(string(first.Data), string(second.Data)); diff != "" {
			t.Errorf("re-apply changed the file (-first +second):\n%s", diff)
		}
		if strings.Contains(before, "\r\n") && strings.Count(string(first.Data), "\n") != strings.Count(string(first.Data), "\r\n") {
			t.Errorf("line endings not preserved: %q", first.Data)
		}
	}
}

func TestMergeTOMLRefuses(t *testing.T) {
	for name, before := range map[string]string{
		"unparsable":        "a = \n",
		"duplicate key":     "a = 1\na = 2\n",
		"redefined table":   "[x]\n[x]\n",
		"unbalanced marker": begin + "a = 1\n",
		"oversized":         strings.Repeat("#", 1<<20+1),
		// A header-like line inside a multi-line string is not a table header:
		// keys inserted after it would land in the string, so the merge refuses
		// rather than leave the required keys unset.
		"header in multi-line string": "note = \"\"\"\n[features]\n\"\"\"\n\n[features]\nother = false\n",
		"header in literal string":    "note = '''\n[features]\n'''\n\n[features]\nother = false\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := MergeTOML(context.Background(), "requirements.toml", []byte(before), tomlPlan())
			if !errors.Is(err, ErrRefused) || got.Data != nil {
				t.Fatalf("not refused: %v %q", err, got.Data)
			}
			if err != nil && strings.Contains(err.Error(), before) && before != "" {
				t.Fatal("error echoes the input")
			}
		})
	}
}

func conflicted(conflicts []TOMLConflict, key string) bool {
	for _, c := range conflicts {
		if c.Key == key {
			return true
		}
	}
	return false
}

// FuzzMergeTOML: any input is refused or merges into strictly valid TOML in
// which every key Guard wrote resolves.
func FuzzMergeTOML(f *testing.F) {
	for _, s := range []string{"", "# c\n\na = 1\n[features]\nx = 1\n", begin + "a = 1\n" + end, "[rules]\nprefix_rules = []\n", "a.b = 1\n[[x]]\n", "s = \"\"\"\n[features]\n\"\"\"\n[features]\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := MergeTOML(context.Background(), "requirements.toml", data, tomlPlan())
		if err != nil {
			if !errors.Is(err, ErrRefused) || got.Data != nil {
				t.Fatalf("error without refusal: %v", err)
			}
			return
		}
		merged := map[string]any{}
		if err := toml.Unmarshal(got.Data, &merged); err != nil {
			t.Fatalf("merged file does not parse: %v", err)
		}
		// Where hooks = true was written rather than reported, it takes effect.
		if !strings.Contains(string(data), "hooks") && !conflicted(got.Conflicts, "features.hooks") {
			if f, ok := merged["features"].(map[string]any); !ok || f["hooks"] != true {
				t.Fatalf("features.hooks neither set nor reported")
			}
		}
	})
}
