// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/parse"
)

// A pipeline whose only gap is one refused local include is incomplete, and
// so is each of its jobs: a refused include never leaves a clean model.
func TestRefusedLocalIncludeIsIncomplete(t *testing.T) {
	t.Parallel()
	notFound := func(context.Context, string, int64) ([]byte, error) { return nil, fs.ErrNotExist }
	denied := func(context.Context, string, int64) ([]byte, error) { return nil, errors.New("denied") }
	for _, tc := range []struct {
		name, include, want string
		read                func(context.Context, string, int64) ([]byte, error)
	}{
		{name: "cycle", include: "/" + entryFile, read: notFound, want: "local|/.gitlab-ci.yml|<unknown>|false|cycle"},
		{name: "outside the unit", include: "../outside.yml", read: notFound, want: "local|../outside.yml|<unknown>|false|outside_unit"},
		{name: "missing", include: "ci/missing.yml", read: notFound, want: "local|ci/missing.yml|<unknown>|false|not_found"},
		{name: "unreadable", include: "ci/x.yml", read: denied, want: "local|ci/x.yml|<unknown>|false|unreadable"},
		{name: "no reader", include: "ci/x.yml", want: "local|ci/x.yml|<unknown>|false|no_reader"},
		{name: "variable", include: "ci/$X.yml", read: notFound, want: "local|ci/$X.yml|<unknown>|false|variable"},
	} {
		out := Parse(context.Background(), Input{
			Unit: testUnit, Path: entryFile, ReadFile: tc.read,
			Data: []byte("include:\n  - local: " + tc.include + "\njob:\n  script: [echo]\n"),
		})
		nodes := renderNodes(out)
		p := pipelineNode(t, nodes)
		diff(t, tc.name+": includes", refLines(p["includes"]), []string{tc.want})
		diff(t, tc.name+": pipeline complete", p["model_complete"], false)
		diff(t, tc.name+": job complete", jobNode(t, nodes, "job")["model_complete"], false)
	}
}

// includeLines is an include: list of n local files ci/0.yml to ci/<n-1>.yml.
func includeLines(n int) string {
	var b strings.Builder
	b.WriteString("include:\n")
	for i := range n {
		fmt.Fprintf(&b, "  - local: ci/%d.yml\n", i)
	}
	b.WriteString("job:\n  script: [echo]\n")
	return b.String()
}

// limitDiags returns the parse_limit_exceeded diagnostics as "path|limit|message".
func limitDiags(out parse.Produced) []string {
	got := []string{}
	for _, d := range out.Diagnostics {
		if d.Code == parse.CodeParseLimitExceeded {
			got = append(got, d.Path+"|"+string(d.Limit)+"|"+d.Message)
		}
	}
	return got
}

// Every include budget, once spent, refuses the further includes as
// unresolved with reason limit, opens none of them, leaves the pipeline
// incomplete and reports the limit once.
func TestIncludeBudgets(t *testing.T) {
	t.Parallel()
	// A comment line, so that a file of the largest size parses to nothing.
	fill := func(n int) []byte {
		line := "#" + strings.Repeat("x", 1022) + "\n"
		return []byte(strings.Repeat(line, n/len(line)) + strings.Repeat("#", n%len(line)))
	}
	maxFile := fill(parse.MaxFileBytes)
	for _, tc := range []struct {
		name     string
		includes int
		served   func(p string) []byte
		opened   int
		// first is the include reference of the first refused file.
		first string
		// diags are the parse_limit_exceeded diagnostics, in order.
		diags []string
	}{
		{
			name: "files", includes: MaxIncludeFiles + 2, opened: MaxIncludeFiles,
			served: func(string) []byte { return []byte("{}\n") },
			first:  fmt.Sprintf("local|ci/%d.yml|<unknown>|false|limit", MaxIncludeFiles),
			diags:  []string{entryFile + "|includes|limit: includes"},
		},
		{
			name: "bytes", includes: 4, opened: 2,
			served: func(string) []byte { return maxFile },
			first:  "local|ci/2.yml|<unknown>|false|limit",
			diags:  []string{entryFile + "|includes|limit: includes"},
		},
		{
			// A file that hits a parse limit spends the budget of the
			// pipeline: the includes after it are not read.
			name: "bomb", includes: 3, opened: 1,
			served: func(string) []byte { return []byte(aliasBomb()) },
			first:  "local|ci/1.yml|<unknown>|false|limit",
			diags:  []string{"ci/0.yml|yaml_aliases|limit: yaml_aliases", entryFile + "|includes|limit: includes"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{read: func(p string, limit int64) ([]byte, error) {
				data := tc.served(p)
				return data[:min(int64(len(data)), limit)], nil
			}}
			out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(includeLines(tc.includes)), ReadFile: rec.ReadFile})
			diff(t, "files opened", len(rec.opened), tc.opened)
			nodes := renderNodes(out)
			p := pipelineNode(t, nodes)
			refs := refLines(p["includes"])
			if len(refs) != tc.includes {
				t.Fatalf("%d include references, want %d: %v", len(refs), tc.includes, refs)
			}
			diff(t, "first refused", refs[tc.opened], tc.first)
			for _, r := range refs[tc.opened:] {
				if !strings.HasSuffix(r, "|false|limit") {
					t.Errorf("include %q after the budget is not refused with reason limit", r)
				}
			}
			diff(t, "pipeline complete", p["model_complete"], false)
			diff(t, "job complete", jobNode(t, nodes, "job")["model_complete"], false)
			diff(t, "limit diagnostics", limitDiags(out), tc.diags)
			diff(t, "unparsed", len(out.Unparsed), 0)
		})
	}
}

// A chain of local includes deeper than MaxIncludeDepth is cut with a
// diagnostic at the file whose include is refused.
func TestIncludeDepthDiagnostic(t *testing.T) {
	t.Parallel()
	rec := &recorder{read: func(p string, _ int64) ([]byte, error) {
		var n int
		if _, err := fmt.Sscanf(p, "ci/%d.yml", &n); err != nil {
			return nil, fs.ErrNotExist
		}
		return fmt.Appendf(nil, "include: ci/%d.yml\n", n+1), nil
	}}
	out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(includeLines(1)), ReadFile: rec.ReadFile})
	diff(t, "files opened", len(rec.opened), MaxIncludeDepth)
	p := pipelineNode(t, renderNodes(out))
	refs := refLines(p["includes"])
	diff(t, "last include", refs[len(refs)-1], fmt.Sprintf("local|ci/%d.yml|<unknown>|false|depth", MaxIncludeDepth))
	diff(t, "pipeline complete", p["model_complete"], false)
	diff(t, "limit diagnostics", limitDiags(out), []string{fmt.Sprintf("ci/%d.yml|include_depth|limit: include_depth", MaxIncludeDepth-1)})
}
