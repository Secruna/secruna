// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanLocalFilesystemInput: a local scan gives rules the
// local_filesystem input in the repository and in the user unit, so a
// selector rule that requires it is assessed. Organisation mode has no local
// file system: the rule is not_assessed unsupported_in_mode there
// (scan-engine §4.4).
func TestScanLocalFilesystemInput(t *testing.T) {
	t.Parallel()

	r := flagRule()
	r.ID, r.Requires = "SCN-999", &rules.Requires{Inputs: []string{"local_filesystem"}}
	run := []*rules.Rule{r}

	records := func(nas []schema.NotAssessed) []string {
		var out []string
		for _, n := range nas {
			if n.RuleID == r.ID {
				out = append(out, n.Reason)
			}
		}
		return out
	}

	env := paths.Env{OS: runtime.GOOS, Home: t.TempDir(), LookupEnv: func(string) (string, bool) { return "", false }, Exists: hostFS{}.isDir}
	local, err := Scan(t.Context(), Options{Scope: "all", Paths: []string{workTree(t)}, Rules: run, User: &UserEnv{Env: env, FS: hostFS{}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(local.Units) != 2 {
		t.Fatalf("local scan: units %+v, want the repository and the user unit", local.Units)
	}
	if got := records(local.NotAssessed); len(got) != 0 {
		t.Errorf("local scan: the rule is not assessed: %q", got)
	}

	src, err := discover.NewMemSource([]discover.MemFile{{Path: ".mcp.json", Content: []byte("{}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	org, err := settled(Options{Rules: run})(t.Context(), github.Unit{ID: "github.com/acme/app", Source: src})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"unsupported_in_mode"}, records(org.NotAssessed)); diff != "" {
		t.Errorf("organisation mode: not_assessed reasons (-want +got):\n%s", diff)
	}
}
