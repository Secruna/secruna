// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// The Select rules of a Row, applied to the walk result.
const (
	// SelectFirstFound keeps only the file of the first such row that is
	// present: the CODEOWNERS order of GitHub (scan-engine §2.2.5).
	SelectFirstFound = "first_found"
	// SelectReferenced keeps a local action only when a workflow of the
	// unit uses its directory as "./<dir>" (scan-engine §2.2.5), or the
	// references are unknown: a workflow cannot be interpreted, or the walk
	// did not reach the workflows. An action that only another action uses
	// is not kept, because local actions are expanded one level deep.
	SelectReferenced = "referenced"
)

// workflowDir is the directory of the workflows of a unit.
const workflowDir = ".github/workflows"

// ghaRows are the rows of scan-engine §2.2.5 in table order.
func ghaRows() []Row {
	const gha = "github-actions"
	var (
		nodesWorkflow = []string{"file", "workflow", "job", "step", "command"}
		nodesLines    = []string{"file"}
	)
	repo := func(p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: gha, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	action := func(name string) Row {
		r := repo(".github/actions/**/"+name, "yaml", "yaml", 4, nodesWorkflow)
		r.Select = SelectReferenced
		return r
	}
	owners := func(p string) Row {
		r := repo(p, "line", "lines", 0, nodesLines)
		r.Select = SelectFirstFound
		return r
	}
	return []Row{
		// *.yml covers the gh-aw lock files *.lock.yml.
		repo(".github/workflows/*.yml", "yaml", "yaml", 0, nodesWorkflow),
		repo(".github/workflows/*.yaml", "yaml", "yaml", 0, nodesWorkflow),
		// gh-aw sources: inventory in v0.1 (assumption A-11).
		repo(".github/workflows/*.md", "markdown", "frontmatter", 0, nodesLines),
		action("action.yml"),
		action("action.yaml"),
		// Format UNVERIFIED; YAML also reads JSON. Only presence and names.
		repo(".github/workflows/actions.lock", "yaml", "yaml", 0, nodesLines),
		owners(".github/CODEOWNERS"),
		owners("CODEOWNERS"),
		owners("docs/CODEOWNERS"),
	}
}

// workflowRefs gathers local uses values from YAML nodes, without interpreting
// shell text or expanding aliases. False means references are uncertain and
// discovered composites must be retained. The existing parser dependency has a
// nesting limit; input and traversal are additionally bounded here. Large or
// ambiguous workflows are left to the normal parsing stage.
func workflowRefs(data []byte, refs map[string]bool) bool {
	if len(data) > MaxScriptBytes {
		return false
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return errors.Is(err, io.EOF)
	}
	type entry struct {
		node  *yaml.Node
		depth int
	}
	pending := []entry{{&doc, 0}}
	count := 0
	for len(pending) > 0 {
		e := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		count++
		n := e.node
		if e.depth > 128 || count > 100_000 || n.Kind == yaml.AliasNode {
			return false
		}
		if n.Kind == yaml.MappingNode {
			seen := map[string]bool{}
			for i := 0; i < len(n.Content); i += 2 {
				key, value := n.Content[i], n.Content[i+1]
				if key.Kind != yaml.ScalarNode || seen[key.Value] {
					return false
				}
				seen[key.Value] = true
				if key.Value != "uses" {
					continue
				}
				if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
					return false
				}
				if strings.HasPrefix(value.Value, "./") {
					refs[path.Clean(value.Value)] = true
				}
			}
		}
		for _, child := range n.Content {
			pending = append(pending, entry{child, e.depth + 1})
		}
	}
	// Multiple documents and malformed trailing input are uncertain too.
	var next yaml.Node
	return errors.Is(dec.Decode(&next), io.EOF)
}

// selectFiles applies the Select rules of the patterns to files, keeping
// walk order, and drops the diagnostic of a dropped file that was refused. A
// link that was not followed keeps its diagnostic, which does not depend on
// its being a candidate. Refused or ambiguous workflows retain discovered
// composites, and so does uncertain, which reports that workflows may exist
// that are not in files.
func selectFiles(files []File, diags []WalkDiagnostic, patterns []Pattern, uncertain bool) ([]File, []WalkDiagnostic) {
	refs := map[string]bool{}
	first := -1
	for _, f := range files {
		if path.Dir(f.Path) == workflowDir && (path.Ext(f.Path) == ".yml" || path.Ext(f.Path) == ".yaml") {
			if f.Refused != "" || f.Unread || f.Content == nil || !workflowRefs(f.Content, refs) {
				uncertain = true
			}
		}
		if f.Pattern.Select == SelectFirstFound {
			if i := patternIndex(patterns, f.Pattern); first < 0 || i < first {
				first = i
			}
		}
	}
	out := files[:0:0]
	dropped := map[WalkDiagnostic]bool{}
	for _, f := range files {
		keep := true
		switch f.Pattern.Select {
		case SelectFirstFound:
			keep = patternIndex(patterns, f.Pattern) == first
		case SelectReferenced:
			keep = uncertain || refs[path.Dir(f.Path)]
		}
		if keep {
			out = append(out, f)
		} else if f.Refused != "" && f.Refused != DiagSymlinkOutsideRoot {
			dropped[WalkDiagnostic{Code: f.Refused, Path: f.Path}] = true
		}
	}
	var kept []WalkDiagnostic
	for _, d := range diags {
		if !dropped[d] {
			kept = append(kept, d)
		}
	}
	return out, kept
}

// workflowsUnseen reports that the walk of st may have missed workflows: its
// PATH does not hold their directory, a limit stopped it, or the directory
// itself has a diagnostic (not listed, or a link that is not followed).
func workflowsUnseen(st *walkState) bool {
	return !st.res.Complete || st.start != "." && !underPath(workflowDir, st.start) ||
		slices.ContainsFunc(st.res.Diagnostics, func(d WalkDiagnostic) bool { return d.Path == workflowDir })
}

// patternIndex returns the table position of p, matched by its glob (a
// Pattern holds a slice and is not comparable).
func patternIndex(patterns []Pattern, p Pattern) int {
	return slices.IndexFunc(patterns, func(q Pattern) bool { return q.Path == p.Path })
}
