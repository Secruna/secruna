// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanInjectedWindowsUser scans a Windows user unit on any runner through
// the injected operating system, environment and file system (scan-engine
// §2.4): the VS Code user settings under
// %APPDATA% are found, modelled and evaluated, and named by logical path.
func TestScanInjectedWindowsUser(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	set = slices.DeleteFunc(set, func(r *rules.Rule) bool { return r.ID != "SCN-401" })

	fsys := enginetest.DriveFS{FS: fstest.MapFS{
		"C/Profiles/alice/AppData/Roaming/Code/User/settings.json": {Data: []byte("{\n  \"chat.tools.global.autoApprove\": true\n}\n")},
	}}
	res, err := engine.Scan(t.Context(), engine.Options{
		Scope: "user", Rules: set,
		User: &engine.UserEnv{
			Env: paths.Env{
				OS: "windows", Home: `C:\Profiles\alice`,
				LookupEnv: func(string) (string, bool) { return "", false },
				Exists:    fsys.IsDir,
			},
			FS: fsys,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete {
		t.Fatalf("incomplete: %s", res.IncompleteReason)
	}
	want := []string{"SCN-401 high user ~/AppData/Roaming/Code/User/settings.json:2"}
	var got []string
	for _, f := range res.Findings {
		got = append(got, findingKey(f))
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
}

func findingKey(f schema.Finding) string {
	return f.RuleID + " " + f.Severity + " " + f.Unit + " " + f.Location.Path + ":" + strconv.Itoa(f.Location.StartLine)
}

// crowdedFS is a user file system in which the directory dir holds more
// entries than any bound a listing asks for: its first entry, repeated.
type crowdedFS struct {
	enginetest.DriveFS

	dir string
}

func (c crowdedFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	if name != c.dir {
		return c.DriveFS.ReadDir(name, n) //nolint:wrapcheck // the walker classifies fs errors
	}
	if n <= 0 {
		return nil, errors.New("unbounded listing of a crowded directory")
	}
	ents, err := c.DriveFS.ReadDir(name, 1)
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}
	return slices.Repeat(ents, n), nil
}

// TestScanInjectedUserEntryLimit: a user directory with more entries than
// the walk may visit makes the run incomplete and leaves a diagnostic; it
// never reads as a clean user unit. The same tree without the crowd is
// complete, so the limit alone makes the difference.
func TestScanInjectedUserEntryLimit(t *testing.T) {
	fsys := enginetest.DriveFS{FS: fstest.MapFS{
		// The crowd repeats a name that no row matches, so that a walk without
		// the limit ends soon, and complete.
		"C/Profiles/alice/.claude/agents/a.txt":       {},
		"C/Profiles/alice/.claude/agents/reviewer.md": {Data: []byte("---\nname: reviewer\ndescription: reviews\n---\nReview.\n")},
	}}
	scan := func(user discover.UserFS) engine.Result {
		t.Helper()
		res, err := engine.Scan(t.Context(), engine.Options{
			Scope: "user",
			User: &engine.UserEnv{
				Env: paths.Env{
					OS: "windows", Home: `C:\Profiles\alice`,
					LookupEnv: func(string) (string, bool) { return "", false },
					Exists:    fsys.IsDir,
				},
				FS: user,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if res := scan(fsys); !res.Complete {
		t.Fatalf("the uncrowded tree is incomplete: %s", res.IncompleteReason)
	}
	res := scan(crowdedFS{DriveFS: fsys, dir: `C:\Profiles\alice\.claude\agents`})
	if res.Complete || res.IncompleteReason != discover.IncompleteWalkLimit {
		t.Errorf("complete = %v, reason %q; want incomplete with %q", res.Complete, res.IncompleteReason, discover.IncompleteWalkLimit)
	}
	if !slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
		return d.Code == discover.DiagWalkLimitReached && d.Path == "~/.claude/agents"
	}) {
		t.Errorf("diagnostics = %+v, want %s on ~/.claude/agents", res.Diagnostics, discover.DiagWalkLimitReached)
	}
}
