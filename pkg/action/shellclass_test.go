// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

// shellClassVector holds the members of a line of shell-class.jsonl
// (guard-classification §9.2) that this test compares: class and tag set.
type shellClassVector struct {
	ID      string
	Scope   json.RawMessage
	Cwd, OS string
	Dialect string
	Cmd     string
	Class   classify.Class
	Tags    *[]string
}

// shellClassScope is a scope as scopes.json and an inline scope write it.
type shellClassScope struct {
	Roots, Writable, ReadOnly, Exclude []string
	Home                               string
}

// classifyScope builds the classify.Scope that Guard builds: every directory
// and every path word goes through this package's path normalisation (§4.2)
// for the vector's operating system. The host file system is not asked
// (noFS), so nothing is known to exist and no link is resolved.
func classifyScope(v shellClassVector, scopes map[string]shellClassScope) (classify.Scope, bool) {
	var raw shellClassScope
	var name string
	if json.Unmarshal(v.Scope, &name) == nil {
		var ok bool
		if raw, ok = scopes[name]; !ok {
			return classify.Scope{}, false
		}
	} else if json.Unmarshal(v.Scope, &raw) != nil || len(raw.Roots) == 0 {
		return classify.Scope{}, false
	}
	osName := v.OS
	if osName == "" {
		osName = goosLinux
	}
	ok := true
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		out, info := normalisePath(p, PathContext{OS: osName}, noFS())
		ok = ok && !info.Unresolved
		return out
	}
	dirs := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, d := range in {
			out = append(out, abs(d))
		}
		return out
	}
	home := abs(raw.Home)
	sc := classify.Scope{
		Roots: dirs(raw.Roots), Writable: dirs(raw.Writable), ReadOnly: dirs(raw.ReadOnly), Exclude: dirs(raw.Exclude),
		Home: home, Cwd: abs(v.Cwd),
	}
	sc.Normalise = func(word, cwd string) (string, bool, bool) {
		p, info := normalisePath(word, PathContext{OS: osName, Home: home, Cwd: cwd}, noFS())
		return p, false, !info.Unresolved
	}
	return sc, ok
}

// TestShellClassThroughNormalisePath runs every POSIX vector of
// shell-class.jsonl through classify.Classify with this package's path
// normalisation as Scope.Normalise, for the vector's operating system: the
// case folding of macOS and Windows, the drive letters, the UNC paths and the
// drive-relative words (unresolved, §4.2 step 4, §4.3) that the vectors
// expect are this package's, not the lexical stand-in of the classify tests.
// A failure names the vector id.
func TestShellClassThroughNormalisePath(t *testing.T) {
	t.Parallel()
	vs, scopes := loadShellClassVectors(t)
	n, folded := 0, 0
	for _, v := range vs {
		if v.Dialect != "" && v.Dialect != classify.DialectPOSIX {
			continue
		}
		n++
		if v.OS == goosDarwin || v.OS == goosWindows {
			folded++
		}
		if p := shellClassProblem(v, scopes); p != "" {
			t.Errorf("%s: %s", v.ID, p)
		}
	}
	t.Logf("%d POSIX vectors through NormalisePath, %d of them for macOS or Windows", n, folded)
	if folded == 0 {
		t.Fatal("no macOS or Windows vector: the run proves nothing about them")
	}
}

// shellClassProblem classifies v and returns what differs from its
// expectation, or "".
func shellClassProblem(v shellClassVector, scopes map[string]shellClassScope) string {
	sc, ok := classifyScope(v, scopes)
	if !ok {
		return "unknown scope or a scope directory that does not normalise"
	}
	got := classify.Classify(v.Cmd, sc, nil)
	var diffs []string
	if got.Class != v.Class {
		diffs = append(diffs, "class = "+string(got.Class)+", want "+string(v.Class))
	}
	if v.Tags != nil && !slices.Equal(sortedTags(got.Tags), sortedTags(*v.Tags)) {
		diffs = append(diffs, "tags = "+strings.Join(sortedTags(got.Tags), " ")+", want "+strings.Join(sortedTags(*v.Tags), " "))
	}
	return strings.Join(diffs, "; ")
}

func sortedTags(tags []string) []string {
	out := slices.Clone(tags)
	slices.Sort(out)
	return slices.Compact(out)
}

// TestShellClassThroughNormalisePathCatchesBreaks is the negative control:
// a drive-relative word expected as read and a case-folded path expected as
// outside must be reported, and so must the same vectors normalised without
// the rules of their operating system (no case folding, no drive letters).
func TestShellClassThroughNormalisePathCatchesBreaks(t *testing.T) {
	t.Parallel()
	vs, scopes := loadShellClassVectors(t)
	for _, c := range []struct {
		id     string
		mutate func(v *shellClassVector)
	}{
		{"WIN-01", func(v *shellClassVector) { v.Class = classify.ClassRead }},
		{"SC-202", func(v *shellClassVector) { v.Class = classify.ClassUnknown }},
		{"SC-201", func(v *shellClassVector) { v.OS = goosLinux }},
		{"SC-202", func(v *shellClassVector) { v.OS = goosLinux }},
		{"SC-203", func(v *shellClassVector) { v.OS = goosLinux }},
	} {
		i := slices.IndexFunc(vs, func(v shellClassVector) bool { return v.ID == c.id })
		if i < 0 {
			t.Fatalf("the vectors have no %s", c.id)
		}
		v := vs[i]
		if shellClassProblem(v, scopes) != "" {
			continue // reported by TestShellClassThroughNormalisePath
		}
		c.mutate(&v)
		if shellClassProblem(v, scopes) == "" {
			t.Errorf("%s broken (%+v): not reported", c.id, v)
		}
	}
}

func loadShellClassVectors(t *testing.T) ([]shellClassVector, map[string]shellClassScope) {
	t.Helper()
	dir := os.DirFS(filepath.FromSlash(pathsConformanceDir))
	f, err := conformance.Load(dir, "shell-class.jsonl", conformance.Placeholders{})
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	vs := make([]shellClassVector, len(f.Vectors))
	for i, v := range f.Vectors {
		if err := v.Decode(&vs[i]); err != nil {
			t.Fatalf("%s: %v", v.ID, err)
		}
	}
	data, err := fs.ReadFile(dir, "scopes.json")
	if err != nil {
		t.Fatalf("read scopes: %v", err)
	}
	var sf struct {
		Scopes map[string]shellClassScope
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&sf); err != nil {
		t.Fatalf("scopes.json: %v", err)
	}
	return vs, sf.Scopes
}
