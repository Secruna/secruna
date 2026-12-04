// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"encoding/json"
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
	for _, tc := range []struct{ name, manifest, file string }{
		{"missing", "", ""},
		{"syntax", "{", ""},
		{"schema", strings.Replace(good, "pr-base/v1", "pr-base/v2", 1), ""},
		{"object name", strings.Replace(good, strings.Repeat("a", 40), "no", 1), ""},
		{"parent", manifestText("", presence(RepoConfigPath, false), presence("../x", false)), ""},
		{"absolute", manifestText("", presence(RepoConfigPath, false), presence("/x", false)), ""},
		{"unclean", manifestText("", presence(RepoConfigPath, false), presence(".secruna/rules/a/../x", false)), ""},
		{"outside", manifestText("", presence(RepoConfigPath, false), presence("other", false)), ""},
		{"duplicate", manifestText("", presence(RepoConfigPath, false), presence(RepoConfigPath, false)), ""},
		{"missing copy", manifestText("", presence(RepoConfigPath, true)), ""},
		{"contradiction", good, RepoConfigPath},
		{"incomplete rules", good, ".secruna/rules/a.yaml"},
		{"missing config entry", manifestText("", presence(".secruna/rules/a.yaml", false)), ""},
		{"missing baseline entry", manifestText("baseline.json", presence(RepoConfigPath, false)), ""},
		{"missing present", manifestText("", map[string]any{"path": RepoConfigPath}), ""},
		{"duplicate key", strings.Replace(good, `"schema":`, `"schema":"secruna.pr-base/v1","schema":`, 1), ""},
		{"unknown key", strings.Replace(good, `"base":`, `"unknown":true,"base":`, 1), ""},
		{"size bomb", strings.Repeat(" ", 5<<20) + good, ""},
		{"depth bomb", strings.Repeat("[", 140) + strings.Repeat("]", 140), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.manifest != "" {
				prWrite(t, dir, ".secruna-pr-base", tc.manifest)
			}
			if tc.file != "" {
				prWrite(t, dir, tc.file, "bytes")
			}
			if got, err := LoadPRBase(t.Context(), dir); err == nil || got != nil {
				t.Fatalf("accepted: %+v %v", got, err)
			}
		})
	}
}

func TestPRBaseConfinedAndLimited(t *testing.T) {
	for _, kind := range []string{"escape", "config size", "rule size", "depth", "canceled"} {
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
			if _, err := LoadPRBase(ctx, dir); err == nil {
				t.Fatal("accepted unsafe input")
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
