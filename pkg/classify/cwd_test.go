// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestCwdBoundaries: a read in an initial directory outside the roots is
// unknown, and an indexed or optioned pushd or popd leaves the directory and
// the stack unresolved.
func TestCwdBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cwd, cmd string
		class    Class
	}{
		{"/etc", "ls", ClassUnknown},
		{"/etc", "grep -r foo", ClassUnknown},
		{"/work/repo/excluded", "ls", ClassUnknown},
		{"/work/repo", "ls", ClassRead},
		{"/etc", "git push", ClassPublish},
		{"/work/repo", "pushd src && pushd +1 && ls", ClassUnknown},
		{"/work/repo", "pushd src && pushd -1 && ls", ClassUnknown},
		{"/work/repo", "pushd src && popd +1 && ls", ClassUnknown},
		{"/work/repo", "pushd src && popd -1 && ls", ClassUnknown},
		{"/work/repo", "pushd src && pushd lib && popd +1 && popd && ls", ClassUnknown},
	} {
		t.Run(tc.cwd+"/"+tc.cmd, func(t *testing.T) {
			sc := testScopes()["SA"]
			sc.Cwd, sc.Exclude = tc.cwd, []string{"/work/repo/excluded"}
			got := Classify(tc.cmd, sc, nil)
			if got.Class != tc.class {
				t.Errorf("class = %s; want %s", got.Class, tc.class)
			}
			if strings.Contains(tc.cmd, "pushd src") {
				last := got.Segments[len(got.Segments)-1]
				if last.Cwd != "" || last.Class != ClassUnknown {
					t.Errorf("last segment = %+v; want unresolved cwd and unknown", last)
				}
			}
		})
	}
}

// TestCwdTracking: the working directory each segment runs in
// (guard-classification §4.2 step 4). An empty directory is unresolved.
func TestCwdTracking(t *testing.T) {
	t.Parallel()
	const w = "/work/repo"
	tests := []struct {
		name, cmd string
		cwds      []string // one per segment, in source order
		class     Class
	}{
		{"and", "cd src && cat main.go", []string{w, w + "/src"}, ClassRead},
		{"semicolon: the cd may fail", "cd src; cd lib; ls", []string{w, "", ""}, ClassRead},
		{"or: the right side runs when cd failed", "cd src || ls", []string{w, w}, ClassRead},
		{"newline", "cd src\nls", []string{w, ""}, ClassRead},
		{"absolute then parent", "cd /work/repo/src/lib && cd .. && ls", []string{w, w + "/src/lib", w + "/src"}, ClassRead},
		{"relative path follows the directory", "cd src && cat ../README.md", []string{w, w + "/src"}, ClassRead},
		{"relative path leaves the roots", "cd src && cat ../../other/a.txt", []string{w, w + "/src"}, ClassUnknown},
		{"quoted directory", `cd "my dir" && ls`, []string{w, w + "/my dir"}, ClassRead},
		{"through a wrapper", "builtin cd src && ls", []string{w, w + "/src"}, ClassRead},
		{"block does not isolate", "{ cd src; }; cat ../../x", []string{w, ""}, ClassUnknown},
		{"subshell isolation", "(cd src && ls); ls", []string{w, w + "/src", w}, ClassRead},
		{"two subshells", "(cd src); (ls)", []string{w, w}, ClassRead},
		{"nested subshells", "(cd src && (cd lib && ls) && ls); ls", []string{w, w + "/src", w + "/src/lib", w + "/src", w}, ClassRead},
		{"pipeline element", "cd src | ls; ls", []string{w, w, w}, ClassRead},
		{"last pipeline element", "ls | cd src; ls", []string{w, w, w}, ClassRead},
		{"background", "cd src & ls", []string{w, w}, ClassRead},
		{"command substitution", `echo "$(cd src && ls)"; ls`, []string{w, w, w + "/src", w}, ClassRead},
		{"cd dash is unresolved", "cd -; cat a/b.txt", []string{w, ""}, ClassUnknown},
		{"cd to a variable is unresolved", "cd $DIR && ls", []string{w, ""}, ClassUnknown},
		{"cd to a glob is unresolved", "cd sr* && ls", []string{w, ""}, ClassUnknown},
		{"unresolved ends with the subshell", "(cd -); cat ./a.txt", []string{w, w}, ClassUnknown},
		{"absolute path after an unresolved cd", "cd - ; cd /work/repo/src && ls", []string{w, "", w + "/src"}, ClassUnknown},
		{"cd without a word is home", "cd && ls", []string{w, "/home/u"}, ClassUnknown},
		{"cd tilde", "cd ~/x && ls", []string{w, "/home/u/x"}, ClassUnknown},
		{"cd with options", "cd -P -- src && ls", []string{w, w + "/src"}, ClassRead},
		{"pushd and popd", "pushd src && pushd lib && popd && ls", []string{w, w + "/src", w + "/src/lib", w + "/src"}, ClassRead},
		{"popd to the start", "pushd src && popd && ls", []string{w, w + "/src", w}, ClassRead},
		{"popd on an empty stack", "popd; ls", []string{w, ""}, ClassUnknown},
		{"pushd without a word", "pushd; ls", []string{w, ""}, ClassUnknown},
		{"stack is per subshell", "pushd src && (popd && ls) && ls", []string{w, w + "/src", w, w + "/src"}, ClassRead},
		{"cd outside the roots", "cd /etc && cat hosts", []string{w, "/etc"}, ClassUnknown},
		{"shell body is its own process", "sh -c 'cd src && ls'; ls", []string{w, w, w + "/src", w}, ClassUnknown},
		{"if body", "if cd src; then ls; fi", []string{w, ""}, ClassRead},
		{"redirected block", "{ cd src && ls; } > /dev/null; ls", []string{w, w + "/src", ""}, ClassRead},
		// A cd that fails leaves the directory where it was.
		{"failed cd then climb", "cd nonexistent/a/b; cd ../../../etc; cat ./hosts", []string{w, "", ""}, ClassUnknown},
		{"cd that did not run", "false && cd .git/refs/heads; cd ../../../etc; ls", []string{w, w, "", ""}, ClassUnknown},
		{"or after a cd that failed", "cd a/b || cat ../x", []string{w, w}, ClassUnknown},
		{"or after an and chain", "cd a && cd b || cat ../x", []string{w, w + "/a", ""}, ClassUnknown},
		{"negated cd", "! cd src && cat ../x", []string{w, ""}, ClassUnknown},
		{"and chain is exact", "cd a && cd b && cat ../x", []string{w, w + "/a", w + "/a/b"}, ClassRead},
		{"after an and chain the cd may have failed", "cd a && ls; cat ../x", []string{w, w + "/a", ""}, ClassUnknown},
		// A loop body runs any number of times.
		{"cd in a loop", "cd a/b/c/d && for i in 1 2 3 4 5; do cd ..; done; cat ./x", []string{w, "", ""}, ClassUnknown},
		{"loop without cd", "for i in 1 2; do cat ./x; done", []string{w}, ClassRead},
		// CDPATH sends a relative cd elsewhere.
		{"cdpath prefix", "CDPATH=/ cd etc && ls", []string{w, ""}, ClassUnknown},
		{"cdpath exported", "export CDPATH=/; cd etc; cat ./hosts", []string{w, w, ""}, ClassUnknown},
		{"cdpath with quotes", `export C"D"PATH=/ && cd etc && ls`, []string{w, w, ""}, ClassUnknown},
		{"cdpath does not apply to ./", "CDPATH=/ cd ./src && cat a.txt", []string{w, w + "/src"}, ClassRead},
	}
	sc := testScopes()["SA"]
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Classify(tc.cmd, sc, nil)
			cwds := make([]string, 0, len(got.Segments))
			for _, s := range got.Segments {
				cwds = append(cwds, s.Cwd)
			}
			if !slices.Equal(cwds, tc.cwds) {
				t.Errorf("Classify(%q) directories = %q, want %q", tc.cmd, cwds, tc.cwds)
			}
			if got.Class != tc.class {
				t.Errorf("Classify(%q) class = %q, want %q", tc.cmd, got.Class, tc.class)
			}
		})
	}
}

// TestCwdStartsAtScopeCwd: Scope.Cwd is the directory of the first segment;
// without it the first root is.
func TestCwdStartsAtScopeCwd(t *testing.T) {
	t.Parallel()
	sc := testScopes()["SA"]
	sc.Cwd = "/work/repo/src"
	got := Classify("cat ../a.txt && echo b > b.txt", sc, nil)
	if got.Class != ClassLocal || len(got.Segments) != 2 || got.Segments[0].Cwd != sc.Cwd {
		t.Fatalf("class = %q, segments = %+v; want local and two segments, the first in %q", got.Class, got.Segments, sc.Cwd)
	}
	want := []PathRef{{Path: "/work/repo/src/b.txt", Op: OpWrite, Source: SourceRedirect}}
	if !slices.Equal(got.Segments[1].Paths, want) {
		t.Errorf("paths = %+v, want %+v", got.Segments[1].Paths, want)
	}
}

// TestCwdEventsAlignWithParse: the walk that tracks the directory yields one
// segment event per segment of Parse, for every command of the parse vectors.
// Classify fails closed when the two differ, so a drift shows here first.
func TestCwdEventsAlignWithParse(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.FromSlash(parseVectorFile))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	vs, err := ParseVectors(data)
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	n := 0
	for _, v := range vs {
		p, err := Parse(v.Cmd)
		if err != nil {
			continue
		}
		events, err := cwdEvents(v.Cmd)
		if err != nil {
			t.Errorf("%s: cwdEvents: %v", v.ID, err)
			continue
		}
		segs, open := 0, 0
		for _, e := range events {
			switch e {
			case evSegment, evAnd, evOr:
				segs++
			case evSave, evSubst:
				open++
			case evRestore:
				open--
			}
			if open < 0 {
				t.Errorf("%s: a restore without a save", v.ID)
			}
		}
		if segs != len(p.Segments) || open != 0 {
			t.Errorf("%s: %d segment events and %d open saves, want %d and 0", v.ID, segs, open, len(p.Segments))
		}
		n++
	}
	if n < 20 {
		t.Fatalf("%d commands compared, want at least 20", n)
	}
}
