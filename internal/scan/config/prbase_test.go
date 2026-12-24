// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func prWrite(t *testing.T, dir, name, data string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func manifestText(baseline string, entries ...map[string]any) string {
	m := map[string]any{"schema": "secruna.pr-base/v1", "base": strings.Repeat("a", 40), "files": entries}
	if baseline != "" {
		m["baseline"] = baseline
	}
	data, _ := json.Marshal(m)
	return string(data)
}

func presence(name string, present bool) map[string]any {
	return map[string]any{"path": name, "present": present}
}

func TestPRBaseWeakening(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	prWrite(t, base, RepoConfigPath, "schema: secruna.scan-config/v1\n")
	prWrite(t, head, RepoConfigPath, "schema: secruna.scan-config/v1\nsuppress: []\n")
	prWrite(t, base, "baseline.json", "base bytes")
	prWrite(t, head, "baseline.json", "replacement bytes")
	prWrite(t, head, ".secruna/rules/hide.yaml", "head-only")
	prWrite(t, base, ".secruna-pr-base", manifestText("baseline.json", presence(RepoConfigPath, true), presence("baseline.json", true)))
	got, err := LoadPRBase(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := got.Changed(t.Context(), head)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".secruna/rules/hide.yaml", RepoConfigPath, "baseline.json"}
	if !reflect.DeepEqual(changed, want) || string(got.Baseline) != "base bytes" || strings.Contains(string(got.Config), "suppress") {
		t.Fatalf("changed %v config %q baseline %q", changed, got.Config, got.Baseline)
	}
}

func TestPRBaseInvalid(t *testing.T) {
	good := manifestText("", presence(RepoConfigPath, false))
	for _, tc := range []struct{ name, manifest, file, want string }{
		{"missing", "", "", "manifest is missing"},
		{"syntax", "{", "", "manifest is not valid bounded JSON"},
		{"schema", strings.Replace(good, "pr-base/v1", "pr-base/v2", 1), "", "does not match secruna.pr-base/v1"},
		{"object name", strings.Replace(good, strings.Repeat("a", 40), "no", 1), "", "does not match secruna.pr-base/v1"},
		{"parent", manifestText("", presence(RepoConfigPath, false), presence("../x", false)), "", "pr-base path is unsafe"},
		{"parent baseline", manifestText("../x", presence(RepoConfigPath, false), presence("../x", false)), "", "baseline path is unsafe"},
		{"absolute", manifestText("", presence(RepoConfigPath, false), presence("/x", false)), "", "pr-base path is unsafe"},
		{"unclean", manifestText("", presence(RepoConfigPath, false), presence(".secruna/rules/a/../x", false)), "", "pr-base path is unsafe"},
		{"format character", manifestText("", presence(RepoConfigPath, false), presence(".secruna/rules/a\u202eb", false)), "", "pr-base path is unsafe"},
		{"outside", manifestText("", presence(RepoConfigPath, false), presence("other", false)), "", "outside the watched set"},
		{"duplicate", manifestText("", presence(RepoConfigPath, false), presence(RepoConfigPath, false)), "", "duplicate path"},
		{"missing copy", manifestText("", presence(RepoConfigPath, true)), "", "listed file is absent from the directory"},
		{"contradiction", good, RepoConfigPath, "absent entry has a file in the directory"},
		{"incomplete rules", good, ".secruna/rules/a.yaml", "rule inventory is incomplete"},
		{"missing config entry", manifestText("", presence(".secruna/rules/a.yaml", false)), "", "lacks the configuration entry"},
		{"missing baseline entry", manifestText("baseline.json", presence(RepoConfigPath, false)), "", "lacks the selected baseline entry"},
		{"missing present", manifestText("", map[string]any{"path": RepoConfigPath}), "", "does not match secruna.pr-base/v1"},
		{"duplicate key", strings.Replace(good, `"schema":`, `"schema":"secruna.pr-base/v1","schema":`, 1), "", "manifest is not valid bounded JSON"},
		{"unknown key", strings.Replace(good, `"base":`, `"unknown":true,"base":`, 1), "", "does not match secruna.pr-base/v1"},
		{"size bomb", strings.Repeat(" ", 5<<20) + good, "", "manifest is unreadable, nonregular or oversized"},
		{"depth bomb", strings.Repeat("[", 140) + strings.Repeat("]", 140), "", "manifest is not valid bounded JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.manifest != "" {
				prWrite(t, dir, ".secruna-pr-base", tc.manifest)
			}
			if tc.file != "" {
				prWrite(t, dir, tc.file, "bytes")
			}
			got, err := LoadPRBase(t.Context(), dir)
			if err == nil || got != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %+v, error %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestPRRelative(t *testing.T) {
	for name, ok := range map[string]bool{
		".secruna/scan.yaml": true, "baseline.json": true, ".secruna/rules/é.yaml": true,
		"": false, ".": false, "..": false, "../x": false, "/x": false, "a//b": false, "a/./b": false,
		"a\\b": false, "c:x": false, "a\x00b": false, "a\nb": false, "a\u202eb": false, "a\u2066b": false,
		"a\u200bb": false, "a\ufeffb": false, "a\U000e0041b": false, "a\u2028b": false, "a\xffb": false,
		strings.Repeat("a", 1025): false,
	} {
		if prRelative(name) != ok {
			t.Errorf("prRelative(%q) = %v", name, !ok)
		}
	}
}

func TestPRBaseHeadFormatCharacter(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	prWrite(t, head, ".secruna/rules/a\u202egnp.yaml", "x")
	prWrite(t, base, ".secruna-pr-base", manifestText("", presence(RepoConfigPath, false)))
	got, err := LoadPRBase(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := got.Changed(t.Context(), head); err == nil || changed != nil || !strings.Contains(err.Error(), "rules path is unsafe") {
		t.Fatalf("changed %q, error %v", changed, err)
	}
}

func TestPRBaseConfinedAndLimited(t *testing.T) {
	for kind, want := range map[string]string{
		"escape":      "listed copy is unreadable, nonregular or oversized",
		"config size": "listed copy is unreadable, nonregular or oversized",
		"rule size":   "listed copy is unreadable, nonregular or oversized",
		"depth":       "rules walk limit reached",
		"canceled":    context.Canceled.Error(),
	} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			entries := []map[string]any{presence(RepoConfigPath, true)}
			prWrite(t, dir, RepoConfigPath, "schema: secruna.scan-config/v1\n")
			switch kind {
			case "escape":
				outside := t.TempDir()
				prWrite(t, outside, "config", "outside")
				if err := os.Remove(filepath.Join(dir, RepoConfigPath)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(outside, "config"), filepath.Join(dir, RepoConfigPath)); err != nil {
					t.Fatal(err)
				}
			case "config size":
				prWrite(t, dir, RepoConfigPath, strings.Repeat("x", (256<<10)+1))
			case "rule size":
				entries = append(entries, presence(".secruna/rules/a.yaml", true))
				prWrite(t, dir, ".secruna/rules/a.yaml", strings.Repeat("x", (64<<10)+1))
			case "depth":
				prWrite(t, dir, ".secruna/rules/"+strings.Repeat("a/", 33)+"x", "x")
			}
			prWrite(t, dir, ".secruna-pr-base", manifestText("", entries...))
			ctx := t.Context()
			if kind == "canceled" {
				var cancel func()
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := LoadPRBase(ctx, dir); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %v, want %q", err, want)
			}
		})
	}
}

func TestPRBasePresenceUnion(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	prWrite(t, base, ".secruna/rules/deleted.yaml", "base")
	prWrite(t, base, ".secruna/rules/same.yaml", "same")
	prWrite(t, head, ".secruna/rules/same.yaml", "same")
	prWrite(t, head, ".secruna/rules/added.yaml", "")
	prWrite(t, base, ".secruna-pr-base", manifestText("", presence(RepoConfigPath, false), presence(".secruna/rules/deleted.yaml", true), presence(".secruna/rules/same.yaml", true)))
	got, err := LoadPRBase(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := got.Changed(t.Context(), head)
	if err != nil || !reflect.DeepEqual(changed, []string{".secruna/rules/added.yaml", ".secruna/rules/deleted.yaml"}) {
		t.Fatalf("changed %v, error %v", changed, err)
	}
}

func TestPRBaseDanglingAbsent(t *testing.T) {
	dir := t.TempDir()
	prWrite(t, dir, ".secruna-pr-base", manifestText("", presence(RepoConfigPath, false)))
	if err := os.MkdirAll(filepath.Join(dir, ".secruna"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(dir, RepoConfigPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPRBase(t.Context(), dir); err == nil {
		t.Fatal("contradictory absent symlink accepted")
	}
}

// TestPRBaseRuleLimits checks each limit of the rules walk at its boundary:
// the largest allowed tree is listed whole, one more entry refuses it.
func TestPRBaseRuleLimits(t *testing.T) {
	deep := func(slashes int) string {
		return prRulesPath + "/" + strings.Repeat("d/", slashes-2) + "r.yaml"
	}
	many := func(n int) []string {
		var names []string
		for i := range n {
			names = append(names, fmt.Sprintf("%s/%d/r%03d.yaml", prRulesPath, i%3, i))
		}
		return names
	}
	for _, tc := range []struct {
		name    string
		files   []string
		entries int
		ok      bool
	}{
		{"200 files", many(200), prMaxEntries, true},
		{"201 files", many(201), prMaxEntries, false},
		{"32 levels", []string{deep(32)}, prMaxEntries, true},
		{"33 levels", []string{deep(33)}, prMaxEntries, false},
		{"entries at the limit", many(9), 12, true}, // 3 directories, 9 files
		{"entries over the limit", many(9), 11, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tc.files {
				prWrite(t, dir, name, "x")
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			names, err := prRuleFiles(t.Context(), root, tc.entries)
			if tc.ok {
				if err != nil || len(names) != len(tc.files) {
					t.Fatalf("%d names, error %v", len(names), err)
				}
				return
			}
			if names != nil || err == nil || !strings.Contains(err.Error(), "rules walk limit reached") {
				t.Fatalf("%d names, error %v", len(names), err)
			}
		})
	}
}

// TestPRBaseManifestLimit: 200 rule files, the configuration and the
// baseline fill the manifest; one more entry refuses it.
func TestPRBaseManifestLimit(t *testing.T) {
	dir := t.TempDir()
	entries := []map[string]any{presence(RepoConfigPath, false), presence("baseline.json", false)}
	for i := range 200 {
		name := fmt.Sprintf("%s/r%03d.yaml", prRulesPath, i)
		prWrite(t, dir, name, "x")
		entries = append(entries, presence(name, true))
	}
	prWrite(t, dir, prManifestPath, manifestText("baseline.json", entries...))
	if _, err := LoadPRBase(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	entries = append(entries, presence(prRulesPath+"/gone.yaml", false))
	prWrite(t, dir, prManifestPath, manifestText("baseline.json", entries...))
	if _, err := LoadPRBase(t.Context(), dir); err == nil {
		t.Fatal("203 entries accepted")
	}
}

// TestPRBaseRulesKept: the rule copies are served from memory, so a change
// of the directory after the load reaches no rule.
func TestPRBaseRulesKept(t *testing.T) {
	dir := t.TempDir()
	prWrite(t, dir, prRulesPath+"/a.yaml", "base")
	prWrite(t, dir, prRulesPath+"/team/b.yaml", "team")
	prWrite(t, dir, prManifestPath, manifestText("", presence(RepoConfigPath, false), presence(prRulesPath+"/a.yaml", true),
		presence(prRulesPath+"/team/b.yaml", true), presence(prRulesPath+"/gone.yaml", false)))
	base, err := LoadPRBase(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	prWrite(t, dir, prRulesPath+"/a.yaml", "replaced")
	prWrite(t, dir, prRulesPath+"/late.yaml", "late")
	fsys := base.Rules()
	for name, want := range map[string]string{prRulesPath + "/a.yaml": "base", prRulesPath + "/team/b.yaml": "team"} {
		if got, err := fs.ReadFile(fsys, name); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	entries, err := fs.ReadDir(fsys, prRulesPath)
	if err != nil || len(entries) != 1 || entries[0].Name() != "a.yaml" {
		t.Fatalf("entries %v, error %v", entries, err)
	}
	for _, name := range []string{prRulesPath + "/gone.yaml", prRulesPath + "/late.yaml", RepoConfigPath, "../x"} {
		if _, err := fs.Stat(fsys, name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: error %v", name, err)
		}
	}
	if _, err := fs.ReadDir(fsys, prRulesPath+"/none"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("absent directory: error %v", err)
	}
}
