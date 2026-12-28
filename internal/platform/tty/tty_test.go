// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// fakeTerminal is a controlling terminal whose input is fixed.
type fakeTerminal struct {
	io.Reader
	bytes.Buffer
	opened, closed bool
}

func (f *fakeTerminal) Read(p []byte) (int, error) { return f.Reader.Read(p) }
func (f *fakeTerminal) Close() error               { f.closed = true; return nil }

// fakeTree is a process tree: pid -> argument vector, and pid -> parent.
type fakeTree struct {
	args   map[int][]string
	parent map[int]int
	fail   int // a look-up of this pid fails
}

func (f fakeTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid == f.fail {
		return nil, 0, errors.New("not readable")
	}
	return f.args[pid], f.parent[pid], nil
}

// chain returns a tree where pid 100+i has the argument vector of names[i] and pid 100+i+1 as
// parent; the last one's parent is 0.
func chain(names ...[]string) fakeTree {
	t := fakeTree{args: map[int][]string{}, parent: map[int]int{}}
	for i, a := range names {
		t.args[100+i] = a
		if i+1 < len(names) {
			t.parent[100+i] = 100 + i + 1
		}
	}
	return t
}

func person(tree ProcessTree, env map[string]string) (Inputs, *fakeTerminal) {
	term := &fakeTerminal{Reader: strings.NewReader("d_abc123\n")}
	return Inputs{
		StdinTerminal: true, StdoutTerminal: true,
		Open:      func() (io.ReadWriteCloser, error) { term.opened = true; return term, nil },
		Getenv:    func(k string) string { return env[k] },
		Processes: tree,
		Parent:    100,
	}, term
}

// TestSystemMapsDescriptors: System asks whether each of standard input and standard output
// is a terminal by its own descriptor; a redirected stdin with a terminal stdout is reported
// as such, and the reverse too.
func TestSystemMapsDescriptors(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	only := func(f *os.File) func(uintptr) bool { return func(fd uintptr) bool { return fd == f.Fd() } }
	cases := []struct {
		name          string
		stdin, stdout *os.File
		isTerm        func(uintptr) bool
		in, out       bool
	}{
		{name: "pipe stdin, terminal stdout", stdin: r, stdout: w, isTerm: only(w), in: false, out: true},
		{name: "terminal stdin, pipe stdout", stdin: r, stdout: w, isTerm: only(r), in: true, out: false},
		{name: "absent streams", isTerm: func(uintptr) bool { return true }},
	}
	for _, c := range cases {
		got := system(c.stdin, c.stdout, c.isTerm)
		if got.StdinTerminal != c.in || got.StdoutTerminal != c.out {
			t.Errorf("%s: stdin %v, stdout %v; want %v, %v", c.name, got.StdinTerminal, got.StdoutTerminal, c.in, c.out)
		}
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()

	shell := []string{"-zsh"}
	term := []string{"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"}
	deep := make([][]string, 0, 18)
	for range MaxAncestors {
		deep = append(deep, shell)
	}
	deep = append(deep, []string{"claude"}) // the 17th ancestor: beyond the walk

	cases := []struct {
		name   string
		mutate func(*Inputs)
		tree   fakeTree
		env    map[string]string
		ok     bool
	}{
		{name: "person in a terminal", tree: chain(shell, term), ok: true},
		{name: "agent beyond 16 ancestors", tree: chain(deep...), ok: true},
		{name: "unrelated variable value", tree: chain(shell), env: map[string]string{"TERM": "xterm"}, ok: true},
		{name: "stdin redirected", tree: chain(shell), mutate: func(in *Inputs) { in.StdinTerminal = false }},
		{name: "stdout redirected", tree: chain(shell), mutate: func(in *Inputs) { in.StdoutTerminal = false }},
		{name: "no controlling terminal", tree: chain(shell), mutate: func(in *Inputs) {
			in.Open = func() (io.ReadWriteCloser, error) { return nil, errors.New("no tty") }
		}},
		{name: "nil open", tree: chain(shell), mutate: func(in *Inputs) { in.Open = nil }},
		{name: "nil environment", tree: chain(shell), mutate: func(in *Inputs) { in.Getenv = nil }},
		{name: "nil process tree", tree: chain(shell), mutate: func(in *Inputs) { in.Processes = nil }},
		{name: "claude child session", tree: chain(shell), env: map[string]string{"CLAUDE_CODE_CHILD_SESSION": "1"}},
		{name: "secruna hook marker", tree: chain(shell), env: map[string]string{"SECRUNA_HOOK": "1"}},
		{name: "ancestor claude", tree: chain(shell, []string{"claude", "--resume"}, term)},
		{name: "ancestor claude by path", tree: chain(shell, []string{"/home/alice/.local/bin/claude"})},
		{name: "ancestor claude under node", tree: chain(shell, []string{"node", "/usr/local/lib/node_modules/.bin/claude"})},
		{name: "ancestor codex", tree: chain([]string{"codex"})},
		{name: "ancestor cursor-agent", tree: chain(shell, shell, []string{"cursor-agent", "-p"})},
		{name: "ancestor agent", tree: chain(shell, []string{"agent"})},
		{name: "ancestor claude.exe", tree: chain(shell, []string{`C:\Tools\Claude.EXE`})},
		{name: "ancestor secruna guard hook", tree: chain(shell, []string{"secruna", "guard", "hook", "--client", "codex"})},
		{name: "ancestor renamed guard hook", tree: chain(shell, []string{"/tmp/x", "guard", "hook"})},
		{name: "ancestor guard hook after a global flag", tree: chain(shell, []string{"secruna", "--home", "/tmp/h", "guard", "hook"})},
		{name: "ancestor claude under node with an option", tree: chain(shell, []string{"node", "--no-warnings", "/usr/local/bin/claude"})},
		{name: "ancestor claude-code package script", tree: chain(shell, []string{"node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"})},
		{name: "ancestor codex package script", tree: chain(shell, []string{"node", "/usr/lib/node_modules/@openai/codex/bin/codex.js"})},
		{name: "node without a visible script", tree: chain(shell, []string{"node"})},
		{name: "node running another script", tree: chain(shell, []string{"node", "/srv/app/index.js", "--port", "8080"}), ok: true},
		{name: "agent at the 16th ancestor", tree: chain(append(deep[:MaxAncestors-1:MaxAncestors-1], []string{"codex"})...)},
		{name: "ancestor look-up fails", tree: func() fakeTree { f := chain(shell, term); f.fail = 101; return f }()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, ft := person(c.tree, c.env)
			if c.mutate != nil {
				c.mutate(&in)
			}
			got, err := Check(t.Context(), in)
			if c.ok {
				if err != nil || got != ft {
					t.Fatalf("Check = %v, %v; want the opened terminal", got, err)
				}
				return
			}
			if !errors.Is(err, ErrRefused) || got != nil {
				t.Fatalf("Check = %v, %v; want ErrRefused", got, err)
			}
			if ft.opened && !ft.closed {
				t.Fatalf("terminal left open after a refusal")
			}
		})
	}
}
