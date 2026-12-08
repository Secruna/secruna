// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/versions"
)

// pluginHome loads testdata/fixtures/plugins/home as /home/alice, a leading
// "dot-" of a path segment written as a dot.
func pluginHome(t *testing.T) fstest.MapFS {
	t.Helper()
	src := os.DirFS("../../../testdata/fixtures/plugins/home")
	m := fstest.MapFS{"home/alice/.config": {Mode: fs.ModeDir}}
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if rest, ok := strings.CutPrefix(s, "dot-"); ok {
				segs[i] = "." + rest
			}
		}
		m[path.Join("home/alice", path.Join(segs...))] = &fstest.MapFile{Data: data}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestScanPluginHomeExecutesNothing scans the fixture home with an installed
// plugin and a skill whose bundled script downloads and runs code
// (FR-1.20, FR-2.6): nothing is executed (run.executed is empty and the
// version runner, which fails the test when called, is never called); the
// script yields SCN-701 at its path and line; the plugin's PreToolUse
// command hook yields the hook finding of SCN-108 with source_kind plugin.
func TestScanPluginHomeExecutesNothing(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	h := homeFS{pluginHome(t)}
	det := versions.NewDetector(versions.Options{
		Getenv: func(string) string { return "" },
		Runner: failRunner{t},
	})

	res, err := Scan(t.Context(), Options{
		Scope: "user", Rules: all, Detector: det,
		User: &UserEnv{
			Env: paths.Env{OS: "linux", Home: "/home/alice", LookupEnv: func(string) (string, bool) { return "", false }, Exists: h.isDir},
			FS:  h,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Executed) != 0 {
		t.Errorf("run.executed = %q, want empty", res.Executed)
	}

	type hit struct {
		Rule, Path string
		Line       int
		SourceKind string
	}

	var got []hit

	for _, f := range res.Findings {
		if f.RuleID != "SCN-701" && f.RuleID != "SCN-108" {
			continue
		}

		var ev struct {
			SourceKind string `json:"source_kind"`
		}
		if err := json.Unmarshal(f.Evidence, &ev); err != nil {
			t.Fatalf("%s evidence: %v", f.RuleID, err)
		}

		got = append(got, hit{f.RuleID, f.Location.Path, f.Location.StartLine, ev.SourceKind})
	}

	slices.SortFunc(got, func(a, b hit) int { return strings.Compare(a.Rule+a.Path, b.Rule+b.Path) })

	want := []hit{
		{"SCN-108", "~/.claude/plugins/cache/acme/lint/1.0.0/hooks/hooks.json", 6, "plugin"},
		{"SCN-701", "~/.claude/skills/acme/scripts/setup.sh", 3, "plugin"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}
