// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testBombYAML is the committed YAML bomb set, seen from this package.
const testBombYAML = "../../../" + bombYAMLDir

// bombReport is a scan report that names every path of paths in a diagnostic
// and in a not_assessed record, and the unreadable git index, after edit.
func bombReport(t *testing.T, rules, files int, paths []string, edit func(diags, open []map[string]string) (d, o []map[string]string)) []byte {
	t.Helper()
	diags, open := []map[string]string{}, []map[string]string{{"reason": reasonGitUnknown}}
	for _, p := range paths {
		diags = append(diags, map[string]string{"path": p})
		open = append(open, map[string]string{"path": p, "reason": reasonUnparsed})
	}
	if edit != nil {
		diags, open = edit(diags, open)
	}
	b, err := json.Marshal(map[string]any{
		"tool":        map[string]int{"rules_count": rules},
		"run":         map[string]any{"complete": true, "files_examined": files},
		"diagnostics": diags, "not_assessed": open,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestWriteBombs: the tree holds every generated bomb and every committed YAML
// bomb at a location that the scan reads, and an absent or empty YAML set is an
// error, not a smaller tree.
func TestWriteBombs(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tree, err := writeBombs(dir, testBombYAML)
	if err != nil {
		t.Fatal(err)
	}
	yamls, err := filepath.Glob(filepath.Join(testBombYAML, "*.yaml"))
	if err != nil || len(yamls) == 0 {
		t.Fatalf("no committed YAML bomb: %v", err)
	}
	if want := 4 + len(yamls); len(tree.reported) != want {
		t.Errorf("reported paths %q, want %d", tree.reported, want)
	}
	if want := len(tree.reported) + 1; tree.files != want { // CODEOWNERS
		t.Errorf("files = %d, want %d", tree.files, want)
	}
	for _, p := range append([]string{"CODEOWNERS", ".git/HEAD", ".git/index"}, tree.reported...) {
		if info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p))); err != nil || info.Size() == 0 {
			t.Errorf("%s is absent or empty: %v", p, err)
		}
	}

	for _, yamlDir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "absent")} {
		if _, err := writeBombs(t.TempDir(), yamlDir); err == nil {
			t.Error("a bomb tree without the YAML bombs was accepted")
		}
	}
}

// TestCheckBombReport: a scan of the bombs counts only when every bomb left a
// diagnostic and a not_assessed record; a bomb that vanished is refused by path.
func TestCheckBombReport(t *testing.T) {
	t.Parallel()

	type records = []map[string]string
	tree := bombTree{reported: []string{".mcp.json", "b.yml"}, files: 3}
	for _, tc := range []struct {
		name  string
		files int
		edit  func(diags, open []map[string]string) (d, o []map[string]string)
		want  string
	}{
		{"every bomb reported", 3, nil, ""},
		{"no diagnostic", 3, func(d, o records) (records, records) { return d[1:], o }, ".mcp.json left no diagnostic"},
		{"assessed", 3, func(d, o records) (records, records) { return d, o[:2] }, "b.yml is not reported as not assessed"},
		{"another reason", 3, func(d, o records) (records, records) {
			o[2]["reason"] = "requires_flag"
			return d, o
		}, "b.yml is not reported as not assessed"},
		{"git index read", 3, func(d, o records) (records, records) { return d, o[1:] }, "the git state is not reported as unknown"},
		{"a file skipped", 2, nil, "examined 2 files, not 3"},
	} {
		err := checkBombReport(bombReport(t, 46, tc.files, tree.reported, tc.edit), 46, tree)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	if err := checkBombReport([]byte("secruna"), 46, tree); err == nil {
		t.Error("a report that is not JSON was accepted")
	}
}
