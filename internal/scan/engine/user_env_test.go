// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// driveFS serves absolute Windows paths ("C:\Profiles\…") from an fs.FS whose
// top directory is the drive letter ("C/Profiles/…"). It is read-only.
type driveFS struct{ fsys fs.FS }

func (d driveFS) key(name string) string {
	return strings.TrimPrefix(strings.ReplaceAll(strings.Replace(name, ":", "", 1), `\`, "/"), "/")
}

func (d driveFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) {
	return fs.ReadDir(d.fsys, d.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (d driveFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Stat(d.fsys, d.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (d driveFS) Open(name string) (io.ReadCloser, error) {
	return d.fsys.Open(d.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (d driveFS) isDir(name string) bool {
	fi, err := fs.Stat(d.fsys, d.key(name))
	return err == nil && fi.IsDir()
}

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

	fsys := driveFS{fstest.MapFS{
		"C/Profiles/alice/AppData/Roaming/Code/User/settings.json": {Data: []byte("{\n  \"chat.tools.global.autoApprove\": true\n}\n")},
	}}
	res, err := engine.Scan(t.Context(), engine.Options{
		Scope: "user", Rules: set,
		User: &engine.UserEnv{
			Env: paths.Env{
				OS: "windows", Home: `C:\Profiles\alice`,
				LookupEnv: func(string) (string, bool) { return "", false },
				Exists:    fsys.isDir,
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
