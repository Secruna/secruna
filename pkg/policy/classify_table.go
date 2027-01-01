// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema"
)

// maxLayerClassify is the number of classify entries that one layer may hold, all its documents
// together: the limit of classify.Table.Extend, which takes a layer once.
const maxLayerClassify = 256

var (
	errClassifyLimit = errors.New("the documents of one layer hold more than 256 classify entries together")
	errReadOnlyScope = errors.New("classify_scope.read_only holds a directory that cannot be resolved; write an absolute path or one below ~, without a pattern")
)

// ClassifyTable is the classification table that decides under c: the built-in table extended
// by the classify entries of c, layer by layer, and by the downgrades that
// allow_classify_downgrade permits (guard-classification §6.8). Without entries it is the shared
// table of classify.Builtin, not a copy. The hook, guard explain, guard replay and the embedded
// tests all take their table from here. On an error a caller must fail closed, never classify
// with the built-in table instead: an entry may raise a class.
func (c *Compiled) ClassifyTable() (*classify.Table, error) {
	if c == nil {
		return nil, errClassify
	}

	builtin, err := classify.Builtin()
	if err != nil {
		return nil, errClassify
	}

	if len(c.Classify) == 0 {
		return builtin, nil
	}

	table := builtin.Clone()
	byLayer := map[Layer][]classify.PolicyEntry{}

	var layers []Layer

	for _, x := range c.Classify {
		if _, seen := byLayer[x.Layer]; !seen {
			layers = append(layers, x.Layer)
		}

		byLayer[x.Layer] = append(byLayer[x.Layer], classify.PolicyEntry{
			Program: x.Entry.Program, Subcommand: x.Entry.Subcommand, ArgsMatch: x.Entry.ArgsMatch,
			Class: classify.Class(x.Entry.Class), Tags: x.Entry.Tags,
		})
	}

	for _, l := range layers {
		if len(byLayer[l]) > maxLayerClassify {
			return nil, errClassifyLimit
		}

		if table.Extend(byLayer[l], string(l)) != nil {
			return nil, errClassify
		}
	}

	for _, g := range c.AllowClassifyDowngrade {
		by := make([]string, len(g.By))
		for i, l := range g.By {
			by[i] = string(l)
		}

		// The merged list does not name the layer that permits. Only org and system may, so the
		// lower of the two stands for both. A permission that the table refuses permits nothing,
		// which is the strict outcome.
		_ = table.AllowDowngrade(string(LayerSystem), g.Entry, by...)
	}

	return table, nil
}

// ClassifyTable is Compiled.ClassifyTable for the embedded tests, which evaluate an effective
// policy without compiling it: the entries are those that Compile keeps.
func (e *Effective) ClassifyTable() (*classify.Table, error) {
	if e == nil {
		return nil, errClassify
	}

	list := make([]compiledClassify, 0, len(e.Classify))
	for _, x := range e.Classify {
		list = append(list, compiledClassify(x))
	}

	list, err := permitted(list, e.AllowClassifyDowngrade, BuiltinDowngrades)
	if err != nil {
		return nil, errClassify
	}

	return (&Compiled{Classify: list, AllowClassifyDowngrade: e.AllowClassifyDowngrade}).ClassifyTable()
}

// ClassifyAction classifies the POSIX shell command of a with table and extra, the classification
// table and the resolved classify_scope of the policy that decides, and returns the subject to
// evaluate: it sets the shell member and the paths of a, and takes the argument words from the
// same unwrapping. When the words do not line up with the segments the subject has none, and
// neither args_match nor args_match_none holds. An action without a complete POSIX command stays
// as it is. The hook, guard explain and guard replay all classify here.
func ClassifyAction(a *action.Action, paths action.PathContext, scopes *action.Scopes, table *classify.Table, extra ClassifyScope) Subject {
	s := Subject{Action: a}
	if a.Shell == nil || a.Shell.Dialect != "posix" || a.Shell.Truncated != nil {
		return s
	}
	roots := slices.Concat(a.WorkspaceRoots, tempRoots(paths, scopes))
	c := classify.Classify(a.Shell.Command, extra.Extend(classify.Scope{
		Roots: roots, Writable: roots, Home: paths.Home, Cwd: a.CWD, InScope: scopes.InScope,
		Normalise: func(word, cwd string) (string, bool, bool) {
			paths.Cwd = cwd
			p, info := action.NormalisePath(word, paths)
			return p, info.Exists, !info.Unresolved
		},
	}), table)
	sh := a.Shell
	sh.Class, sh.Tags, sh.Programs, sh.ParseError, sh.Segments = string(c.Class), c.Tags, c.Programs, c.ParseError, nil
	a.Paths, a.PathsUnresolved = nil, c.ParseError != ""
	for _, seg := range c.Segments {
		out := schema.Segment{Program: seg.Program, Subcommand: seg.Subcommand, Class: string(seg.Class), Tags: seg.Tags, CWD: seg.Cwd, Rule: seg.Rule, Wrappers: seg.Wrappers, Depth: &seg.Depth}
		for _, ref := range seg.Paths {
			if ref.Path == "" {
				a.PathsUnresolved = true
				continue
			}
			out.Paths = append(out.Paths, schema.PathRef{Path: ref.Path, Op: ref.Op, Source: ref.Source, Exists: &ref.Exists})
		}
		a.Paths = append(a.Paths, out.Paths...)
		sh.Segments = append(sh.Segments, out)
	}
	effective, err := classify.Unwrap(sh.Command)
	if err != nil {
		return s
	}
	var flat []classify.Effective
	var walk func([]classify.Effective)
	walk = func(es []classify.Effective) {
		for _, e := range es {
			flat = append(flat, e)
			walk(e.Inner)
		}
	}
	walk(effective)
	if len(flat) != len(c.Segments) {
		return s
	}
	for i, e := range flat {
		if e.Program != c.Segments[i].Program {
			return s
		}
	}
	for _, e := range flat {
		s.Args = append(s.Args, e.Args)
		s.Written = append(s.Written, e.Word)
	}
	return s
}

// tempRoots are the fixed temporary directories of the device that the built-in scope temp holds: a
// command may read and write below them as below the workspace (guard-classification §6.2). One that
// links to a place outside the scope is left out, and so is one that holds the home directory: it
// would take the files of the home with it. The per-user directory of macOS has no fixed name, so a
// command that names it is classified as one that leaves the workspace.
func tempRoots(paths action.PathContext, scopes *action.Scopes) []string {
	paths.Cwd = ""

	home, info := action.NormalisePath("~", paths)
	if info.Unresolved {
		return nil
	}

	var roots []string

	for _, dir := range [...]string{"/tmp", "/var/tmp", "c:/windows/temp"} {
		p, info := action.NormalisePath(dir, paths)
		if !info.Unresolved && scopes.InScope(p+"/x", action.ScopeTemp) && !strings.HasPrefix(home+"/", p+"/") {
			roots = append(roots, p)
		}
	}

	return roots
}

// Resolve returns s with every directory in the form resolve gives it. A read_roots or writable
// directory that cannot be resolved is left out: it would widen what counts as read or local. A
// read_only directory that cannot be resolved is an error, on which a caller must fail closed:
// without it a write there would keep its class.
func (s ClassifyScope) Resolve(resolve func(dir string) (string, bool)) (ClassifyScope, error) {
	all := func(dirs []string) ([]string, bool) {
		var out []string

		for _, d := range dirs {
			if p, ok := resolve(d); ok {
				out = append(out, p)
			}
		}

		return out, len(out) == len(dirs)
	}

	var out ClassifyScope

	out.ReadRoots, _ = all(s.ReadRoots)
	out.Writable, _ = all(s.Writable)

	var ok bool
	if out.ReadOnly, ok = all(s.ReadOnly); !ok {
		return ClassifyScope{}, errReadOnlyScope
	}

	return out, nil
}

// ForDevice is Resolve with the paths of a device. A relative directory is unresolved: a policy
// has no working directory.
func (s ClassifyScope) ForDevice(paths action.PathContext) (ClassifyScope, error) {
	paths.Cwd = ""

	return s.Resolve(func(dir string) (string, bool) {
		p, info := action.NormalisePath(dir, paths)

		return p, !info.Unresolved
	})
}

// Extend adds the directories of s, which Resolve returned, to the scope of a classification
// (guard-classification §6.2). A writable directory is also a root.
func (s ClassifyScope) Extend(scope classify.Scope) classify.Scope {
	scope.Roots = slices.Concat(scope.Roots, s.ReadRoots, s.Writable)
	scope.Writable = slices.Concat(scope.Writable, s.Writable)
	scope.ReadOnly = slices.Concat(scope.ReadOnly, s.ReadOnly)

	return scope
}

// syntheticDir resolves a classify_scope directory of an embedded test lexically, for the
// synthetic home.
func syntheticDir(dir string) (string, bool) {
	for _, v := range [...]string{"~", "$HOME", "${HOME}"} {
		if rest, ok := strings.CutPrefix(dir, v); ok && (rest == "" || rest[0] == '/') {
			dir = SyntheticHome + rest

			break
		}
	}

	if !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "$`*?[") {
		return "", false
	}

	return path.Clean(dir), true
}
