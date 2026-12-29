// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// injectedUser is a user environment of goos over fsys with the environment
// variables vars; user is the file system the scan reads.
func injectedUser(fsys enginetest.DriveFS, user discover.UserFS, goos, home string, vars map[string]string) *engine.UserEnv {
	return &engine.UserEnv{
		Env: paths.Env{
			OS: goos, Home: home,
			LookupEnv: func(name string) (string, bool) { v, ok := vars[name]; return v, ok },
			Exists:    fsys.IsDir,
		},
		FS: user,
	}
}

// TestScanInjectedUserLinks: links of an injected file system are recorded as
// those of the process are (scan-engine §2.5), in Windows and POSIX paths on
// any runner: inside the home directory, outside it, through a linked
// directory and through a relocated root that is itself a link. A file system
// that cannot resolve links leaves the fact unknown, never none.
func TestScanInjectedUserLinks(t *testing.T) {
	doc := &fstest.MapFile{Data: []byte(agentDoc)}
	link := func(target string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
	}
	atDefault := []string{"home-link.md inside", "outside-link.md outside", "outside.md outside", "regular.md none"}

	for _, tc := range []struct{ name, goos, home, conf, root string }{
		{"windows", "windows", `C:\Profiles\alice`, `C:\conf`, "C/"},
		{"linux", "linux", "/Profiles/alice", "/conf", ""},
	} {
		d := enginetest.DriveFS{FS: fstest.MapFS{
			tc.root + "Profiles/alice/.claude/agents/regular.md":      doc,
			tc.root + "Profiles/alice/.claude/agents/home-link.md":    link("../../notes/home.md"),
			tc.root + "Profiles/alice/.claude/agents/outside-link.md": link("../../../bob/notes/outside.md"),
			tc.root + "Profiles/alice/.claude/commands/shared":        link("../../../bob/notes"),
			tc.root + "Profiles/alice/notes/home.md":                  doc,
			tc.root + "Profiles/bob/notes/outside.md":                 doc,
			tc.root + "conf":                      link("real-conf"),
			tc.root + "real-conf/agents/moved.md": doc,
		}}

		for _, sub := range []struct {
			name            string
			user            discover.UserFS
			vars            map[string]string
			facts, followed []string
		}{
			{"default root", d, nil, atDefault, []string{"home-link.md", "outside-link.md", "outside.md"}},
			{"relocated root", d, map[string]string{"CLAUDE_CONFIG_DIR": tc.conf}, []string{"moved.md outside"}, []string{"moved.md"}},
			{
				"no link resolution",
				struct{ discover.UserFS }{d},
				nil,
				[]string{"home-link.md unknown", "outside-link.md unknown", "outside.md unknown", "regular.md unknown"},
				nil,
			},
		} {
			t.Run(tc.name+"/"+sub.name, func(t *testing.T) {
				res, err := engine.Scan(t.Context(), engine.Options{Scope: "user", User: injectedUser(d, sub.user, tc.goos, tc.home, sub.vars)})
				if err != nil {
					t.Fatal(err)
				}
				facts, followed := linkFacts(t, res)
				if diff := cmp.Diff(sub.facts, facts); diff != "" {
					t.Errorf("symlink facts (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(sub.followed, followed); diff != "" {
					t.Errorf("symlink_followed (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestScanInjectedTrustPathNotAssessed: a trusted path of an injected user
// unit is not probed, so SCN-304 is not assessed on it and never clean, also
// when the path holds several work trees.
func TestScanInjectedTrustPathNotAssessed(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	set = slices.DeleteFunc(set, func(r *rules.Rule) bool { return r.ID != "SCN-304" })

	d := enginetest.DriveFS{FS: fstest.MapFS{
		"home/alice/.claude.json":    {Data: []byte(`{"projects": {"/home/alice/src": {"hasTrustDialogAccepted": true}}}`)},
		"home/alice/src/a/.git/HEAD": {},
		"home/alice/src/b/.git/HEAD": {},
	}}
	res, err := engine.Scan(t.Context(), engine.Options{Scope: "user", Rules: set, User: injectedUser(d, d, "linux", "/home/alice", nil)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("findings without a probe: %+v", res.Findings)
	}
	if !slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool {
		return n.RuleID == "SCN-304" && n.Reason == discover.ReasonUnsupportedInMode
	}) {
		t.Errorf("not_assessed = %+v, want SCN-304 %s", res.NotAssessed, discover.ReasonUnsupportedInMode)
	}
}
