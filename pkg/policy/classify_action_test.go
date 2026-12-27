// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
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

// TestEffectiveClassifyTableFailsClosed: without an effective policy there is no table, never the
// built-in table instead.
func TestEffectiveClassifyTableFailsClosed(t *testing.T) {
	var none *Effective
	if table, err := none.ClassifyTable(); err == nil || table != nil {
		t.Errorf("table %v, error %v; want an error and no table", table != nil, err)
	}
}
