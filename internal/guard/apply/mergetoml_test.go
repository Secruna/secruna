// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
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

// TestMergeTOMLKeepsBlankLines: removing earlier blocks gives back the administrator's file exactly. Only the
// separator Guard wrote before the tail block goes; a blank line of the administrator stays.
func TestMergeTOMLKeepsBlankLines(t *testing.T) {
	plans := map[string][]compile.TOMLTable{"head": tomlPlan()[:1], "tail": tomlPlan()[1:2], "head and tail": tomlPlan()[:2]}
	for _, before := range []string{
		"", "\n", "\n\n", "  \n", "# Acme\n", "# Acme\n\n", "# Acme\r\n\r\n", "# Acme\n\n\n", "# Acme\n \t\n",
		"a = 1\n", "a = 1\n\n", "a = 1\n\n\n", "a = 1\n  \n", "[features]\n", "[features]\n\n",
	} {
		for name, plan := range plans {
			first := mergeTOML(t, before, plan)
			if second := mergeTOML(t, string(first.Data), plan); string(second.Data) != string(first.Data) {
				t.Errorf("%s, %q: re-apply changed %q to %q", name, before, first.Data, second.Data)
			}
			lines, ok := removeBlocks(strings.SplitAfter(string(first.Data), "\n"))
			if got := strings.Join(lines, ""); !ok || got != before {
				t.Errorf("%s: removal gives %q, want %q", name, got, before)
			}
		}
	}
	// The administrator edited around a tail block, which now has no separator of its own.
	head, tail := begin+"a = 1\n"+end, begin+"[features]\nhooks = true\n"+end
	for before, want := range map[string]string{
		"\n" + tail:                "\n",
		"a = 1\n \t\n" + tail:      "a = 1\n \t\n",
		"# Acme\n\n" + head + tail: "# Acme\n\n",
	} {
		lines, ok := removeBlocks(strings.SplitAfter(before, "\n"))
		if got := strings.Join(lines, ""); !ok || got != want {
			t.Errorf("%q: removal gives %q, want %q", before, got, want)
		}
	}
}

// TestMergeTOMLFindsRealHeaders: keys go after the header that TOML defines, however it is spelled, and
// never after a line of a value that only looks like one.
func TestMergeTOMLFindsRealHeaders(t *testing.T) {
	plan := tomlPlan()[1:2] // [features] hooks = true
	block := begin + "hooks = true\n" + end
	for name, tc := range map[string]struct{ before, after string }{
		"header in multi-line string": {"note = \"\"\"\n[features]\n\"\"\"\n\n[features]\n", "other = false\n"},
		"header in literal string":    {"note = '''\n[features]\n'''\n\n[features]\n", "other = false\n"},
		"header-like array element":   {"[x]\nlist = [\n[\"features\"]\n]\n[features]\n", "other = false\n"},
		"quoted name and comment":     {"[\"features\"] # Acme\n", "other = false\n"},
		"spaces and quotes":           {"  [ 'features' ]  # \"x\" ]\n", "other = false\n"},
		"escaped name":                {"[\"f\\u0065atures\"]\n", "other = false\n"},
		"hash and bracket in a name":  {"[\"a#b]\"]\nx = 1\n[features]\n", "other = false\n"},
		"dot in a quoted name":        {"[\"x.features\"]\ny = 1\n[x.features]\nz = 1\n[features]\n", "other = false\n"},
	} {
		t.Run(name, func(t *testing.T) {
			got := mergeTOML(t, tc.before+tc.after, plan)
			if diff := cmp.Diff(tc.before+block+tc.after, string(got.Data)); diff != "" || len(got.Conflicts) != 0 {
				t.Errorf("conflicts %v, data (-want +got):\n%s", got.Conflicts, diff)
			}
		})
	}
	// A quoted name with a dot is one segment: it is not the table of the same dotted spelling.
	got := mergeTOML(t, "[\"x.y\"]\na = 1\n[x.y]\nb = 1\n", []compile.TOMLTable{{Name: "x.y", Keys: []compile.TOMLKey{{Key: "c", Value: "1"}}}})
	if want := "[\"x.y\"]\na = 1\n[x.y]\n" + begin + "c = 1\n" + end + "b = 1\n"; string(got.Data) != want {
		t.Errorf("got %q, want %q", got.Data, want)
	}
}

// TestMergeTOMLInlineParent: TOML does not let a header extend an inline table, so the new table is a conflict
// that names what is required.
func TestMergeTOMLInlineParent(t *testing.T) {
	for _, before := range []string{"mcp_servers = {}\n", "mcp_servers = { other = { url = \"https://other.example.com\" } }\n"} {
		got := mergeTOML(t, before, tomlPlan()[3:])
		want := []TOMLConflict{{Key: "mcp_servers.docs", Value: "[mcp_servers.docs]\nidentity = { url = \"https://docs.example.com/mcp\" }\n"}}
		if diff := cmp.Diff(want, got.Conflicts); diff != "" || string(got.Data) != before {
			t.Errorf("%q: data %q, conflicts (-want +got):\n%s", before, got.Data, diff)
		}
	}
}

func TestMergeTOMLQuotedServerName(t *testing.T) {
	plan := []compile.TOMLTable{{Name: `mcp_servers."a\"b.c"`, Whole: true, Keys: []compile.TOMLKey{{Key: "identity", Value: `{ url = "https://docs.example.com/mcp" }`}}}}
	first := mergeTOML(t, "", plan)
	if len(first.Conflicts) != 0 || !strings.Contains(string(first.Data), plan[0].Name) {
		t.Fatalf("not written: %q %v", first.Data, first.Conflicts)
	}
	unowned := strings.NewReplacer(begin, "", end, "").Replace(string(first.Data))
	if got := mergeTOML(t, unowned, plan); len(got.Conflicts) != 1 || string(got.Data) != unowned {
		t.Fatalf("existing table not reported: %q %v", got.Data, got.Conflicts)
	}
}

func TestMergeTOMLRefuses(t *testing.T) {
	for name, before := range map[string]string{
		"unparsable":        "a = \n",
		"duplicate key":     "a = 1\na = 2\n",
		"redefined table":   "[x]\n[x]\n",
		"unbalanced marker": begin + "a = 1\n",
		"oversized":         strings.Repeat("#", 1<<20+1),
		// Marker lines inside a value are the administrator's text, not a Guard
		// block: removing them would delete that text.
		"marker in multi-line string": "note = \"\"\"\n" + begin + "kept\n" + end + "\"\"\"\n",
		"marker in literal string":    "note = '''\r\n" + strings.ReplaceAll(begin+"kept\n"+end, "\n", "\r\n") + "'''\r\n",
		"marker in array":             "list = [\n" + begin + "1,\n" + end + "]\n",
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
// which every key Guard wrote resolves, and which a remove strips again.
func FuzzMergeTOML(f *testing.F) {
	for _, s := range []string{"", "# c\n\na = 1\n[features]\nx = 1\n", begin + "a = 1\n" + end, "[rules]\nprefix_rules = []\n", "a.b = 1\n[[x]]\n", "s = \"\"\"\n[features]\n\"\"\"\n[features]\n", "s = \"\"\"\n" + begin + end + "\"\"\"\n", "mcp_servers = {}\n", bom + "[otel]\nenvironment = \"prod\""} {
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
		if err := toml.Unmarshal(bytes.TrimPrefix(got.Data, []byte(bom)), &merged); err != nil {
			t.Fatalf("merged file does not parse: %v", err)
		}
		// Where hooks = true was written rather than reported, it takes effect.
		if !strings.Contains(string(data), "hooks") && !conflicted(got.Conflicts, "features.hooks") {
			if f, ok := merged["features"].(map[string]any); !ok || f["hooks"] != true {
				t.Fatalf("features.hooks neither set nor reported")
			}
		}
		checkStrip(t, File{Path: "requirements.toml", Format: "toml", Strategy: "merge_toml"}, data, got.Data)
	})
}
