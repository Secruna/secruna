// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The call-graph half of rule SEC-36: the hook starts no program but secruna sync. In the code that ships of the
// hook and of every package of the tree it reaches, a process start is named only in startSync of the hook, which
// passes os.StartProcess to spawnSync. A reference counts, not only a call, so a start handed on as a value is
// found as well. The check reads the syntax, not the types; a dot import of a package with a start would hide the
// name, so it counts as a start.

// spawnFunc is the one function of the hook that may name a process start.
const spawnFunc = "startSync"

// processStarts are the names of each package that start a program.
func processStarts() map[string][]string {
	return map[string][]string{
		"os":                    {"StartProcess"},
		"syscall":               {"ForkExec", "StartProcess", "Exec"},
		"golang.org/x/sys/unix": {"Exec"},
	}
}

// startsOutsideSpawn returns the edge check of SEC-36 for the hook package: every process start that the code that
// ships of hook, or of a package of the tree that it reaches, names outside the hook's startSync. A file that
// cannot be read or parsed is a violation: what it starts is unknown.
func startsOutsideSpawn(hook string) func(g *graph) []string {
	return func(g *graph) []string {
		var found []string

		seen, queue := map[string]bool{hook: true}, []string{hook}
		for ; len(queue) > 0; queue = queue[1:] {
			id := queue[0]

			for _, file := range g.goFiles[id] {
				found = append(found, startsIn(g.root, file, id == hook)...)
			}

			for _, to := range g.imports[id] {
				if !seen[to] && inRoot(g, to) {
					seen[to] = true
					queue = append(queue, to)
				}
			}
		}

		return found
	}
}

// startsIn returns the process starts that one file names outside the allowed function, in the order of the
// source. inHook allows the references in startSync. A message never carries content of the file.
func startsIn(root, file string, inHook bool) []string {
	src, err := readFile(filepath.Join(root, filepath.FromSlash(file)), maxGoFile)
	if err == nil {
		var tree *ast.File
		if tree, err = parser.ParseFile(token.NewFileSet(), file, src, parser.SkipObjectResolution); err == nil {
			return startsInTree(file, tree, inHook)
		}
	}

	return []string{fmt.Sprintf("%s: cannot be read or parsed, so what it starts is unknown", file)}
}

func startsInTree(file string, tree *ast.File, inHook bool) []string {
	var found []string

	names := map[string]string{} // local name -> import path, for the packages of processStarts
	for _, spec := range tree.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if _, ok := processStarts()[path]; err != nil || !ok {
			continue
		}

		local := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}

		switch local {
		case "_":
		case ".":
			found = append(found, fmt.Sprintf("%s: dot import of %s hides its process starts", file, path))
		default:
			names[local] = path
		}
	}

	for _, decl := range tree.Decls {
		fn := ""
		if d, ok := decl.(*ast.FuncDecl); ok && d.Recv == nil {
			fn = d.Name.Name
		}

		ast.Inspect(decl, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}

			x, ok := sel.X.(*ast.Ident)
			if !ok || !slices.Contains(processStarts()[names[x.Name]], sel.Sel.Name) {
				return true
			}

			if !inHook || fn != spawnFunc || names[x.Name] != "os" {
				found = append(found, fmt.Sprintf("%s: %s.%s outside %s of the hook (only secruna sync is started)",
					file, names[x.Name], sel.Sel.Name, spawnFunc))
			}

			return true
		})
	}

	return found
}
