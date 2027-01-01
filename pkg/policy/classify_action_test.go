// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"runtime"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// TestClassifyAction: a POSIX command gets the class of the policy's table, the paths of its
// segments and the argument words parallel to the segments, those of an inner command included.
// A command that does not parse has unresolved paths and no words. Another dialect, a truncated
// command and an action without a shell member stay as they are.
func TestClassifyAction(t *testing.T) {
	const work, shared = "/nonexistent/work", "/nonexistent/shared/x"

	table, err := (&Compiled{Classify: []compiledClassify{
		{Layer: LayerUser, Entry: ClassifyEntry{Program: OneOrMore{"acme-lint"}, Class: "local"}},
	}}).ClassifyTable()
	if err != nil {
		t.Fatal(err)
	}

	paths := action.PathContext{OS: "linux", Home: "/nonexistent/home", Cwd: work}

	scopes, err := action.NewScopes(paths, []string{work}, nil)
	if err != nil {
		t.Fatal(err)
	}

	run := func(shell *schema.ActionShell) (Subject, *action.Action) {
		a := &action.Action{Kind: "shell", CWD: work, WorkspaceRoots: []string{work}, Shell: shell}

		return ClassifyAction(a, paths, scopes, table, ClassifyScope{ReadRoots: []string{"/nonexistent/shared"}}), a
	}

	for _, tc := range []struct {
		command, class    string
		programs, written []string
		args              [][]string
		paths             []string
		unresolved        bool
	}{
		{
			command: "acme-lint run", class: "local", programs: []string{"acme-lint"}, written: []string{"acme-lint"},
			args: [][]string{{"run"}},
		},
		{
			command: "acme-lint run && /usr/bin/cat " + shared, class: "local", programs: []string{"acme-lint", "cat"},
			written: []string{"acme-lint", "/usr/bin/cat"}, args: [][]string{{"run"}, {shared}}, paths: []string{shared},
		},
		{command: `echo "`, class: "unknown", unresolved: true},
	} {
		t.Run(tc.command, func(t *testing.T) {
			s, a := run(&schema.ActionShell{Command: tc.command, Dialect: "posix"})
			if s.Action != a {
				t.Fatal("the subject does not hold the action")
			}

			var programs, refs []string
			for _, seg := range a.Shell.Segments {
				programs = append(programs, seg.Program)
			}

			for _, ref := range a.Paths {
				refs = append(refs, ref.Path)
			}

			equal(t, "class", a.Shell.Class, tc.class)
			equal(t, "programs", programs, tc.programs)
			equal(t, "written", s.Written, tc.written)
			equal(t, "args", s.Args, tc.args)
			equal(t, "paths", refs, tc.paths)
			equal(t, "paths unresolved", a.PathsUnresolved, tc.unresolved)
		})
	}

	t.Run("inner command", func(t *testing.T) {
		s, a := run(&schema.ActionShell{Command: "sh -c 'acme-lint run'", Dialect: "posix"})
		equal(t, "words per segment", len(s.Args), len(a.Shell.Segments))
		equal(t, "written words per segment", len(s.Written), len(a.Shell.Segments))

		if n := len(s.Args); n < 2 {
			t.Fatalf("%d segments, want the shell and its inner command", n)
		}

		equal(t, "inner words", s.Args[len(s.Args)-1], []string{"run"})
	})

	t.Run("unresolved path", func(t *testing.T) {
		if _, a := run(&schema.ActionShell{Command: `rm "$UNSET"`, Dialect: "posix"}); !a.PathsUnresolved {
			t.Error("a path known only at run time counts as resolved")
		}
	})

	cut := true
	for name, shell := range map[string]*schema.ActionShell{
		"another dialect": {Command: "acme-lint run", Dialect: "powershell", Class: "unknown"},
		"truncated":       {Command: "acme-lint run", Dialect: "posix", Class: "unknown", Truncated: &cut},
		"no shell":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			s, a := run(shell)
			if s.Action != a || s.Args != nil || s.Written != nil || a.Paths != nil {
				t.Errorf("subject %+v of %+v, want the action untouched", s, a)
			}

			if shell != nil && (shell.Class != "unknown" || shell.Segments != nil) {
				t.Errorf("shell %+v, want it untouched", shell)
			}
		})
	}
}

// TestClassifyActionTemp: a shell command may read and write below the temporary directories of the
// device as it may below the workspace (guard-classification §6.2). What leaves them, runs a file
// of them or only looks like them stays unknown. A temporary directory that holds the home
// directory widens nothing: it would take the files of the home with it.
func TestClassifyActionTemp(t *testing.T) {
	const work, apart, below = "/nonexistent/work", "/nonexistent/home", "/tmp/acme-home"

	device := "linux"
	if runtime.GOOS == "darwin" {
		device = "darwin" // /tmp is a link there, and the scope temp holds its target
	}

	for _, tc := range []struct{ home, command, class string }{
		{apart, "grep -n foo /tmp/acme/a.log | head", "read"},
		{apart, "cd /tmp/acme && ls", "read"},
		{apart, "grep -rn foo . > /tmp/acme.log", "read"},
		{apart, "go test ./... > /tmp/acme.log 2>&1; tail -5 /tmp/acme.log", "local"},
		{apart, "rm -rf /tmp/acme", "local"},
		{apart, "git push > /tmp/acme.log", "publish"},
		{apart, "cat /tmp/acme/../../nonexistent/a.txt", "unknown"},
		{apart, "cat /tmpacme/a.txt", "unknown"},
		{apart, "cat /nonexistent/other/a.txt", "unknown"},
		{apart, "cp /tmp/acme.txt ~/a.txt", "unknown"},
		{apart, "cat /tmp/*/a.txt", "unknown"},
		{apart, "bash /tmp/acme.sh", "unknown"},
		{apart, "/tmp/acme/go test", "unknown"},
		{below, "cat ~/notes.txt", "unknown"},
		{below, "cat /tmp/acme/a.log", "unknown"},
	} {
		t.Run(tc.command+" with home "+tc.home, func(t *testing.T) {
			paths := action.PathContext{OS: device, Home: tc.home, Cwd: work}

			scopes, err := action.NewScopes(paths, []string{work}, nil)
			if err != nil {
				t.Fatal(err)
			}

			a := &action.Action{Kind: "shell", CWD: work, WorkspaceRoots: []string{work}, Shell: &schema.ActionShell{Command: tc.command, Dialect: "posix"}}
			ClassifyAction(a, paths, scopes, nil, ClassifyScope{})
			equal(t, "class", a.Shell.Class, tc.class)
			equal(t, "workspace roots", a.WorkspaceRoots, []string{work})
		})
	}
}

// TestEffectiveClassifyTableFailsClosed: without an effective policy there is no table, never the
// built-in table instead.
func TestEffectiveClassifyTableFailsClosed(t *testing.T) {
	var none *Effective
	if table, err := none.ClassifyTable(); err == nil || table != nil {
		t.Errorf("table %v, error %v; want an error and no table", table != nil, err)
	}
}
