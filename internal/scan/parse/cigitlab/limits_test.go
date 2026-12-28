// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// extendsChain is a job that extends .c1, which extends .c2 and so on up to
// .c<n>, which holds the script.
func extendsChain(n int) string {
	var b strings.Builder
	b.WriteString("job:\n  extends: .c1\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, ".c%d:\n  extends: .c%d\n", i, i+1)
	}
	fmt.Fprintf(&b, ".c%d:\n  script: [echo base]\n", n)
	return b.String()
}

// A chain of extends up to maxExtendsDepth is expanded; the base beyond it
// is unresolved and the job incomplete.
func TestExtendsDepth(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseText(extendsChain(maxExtendsDepth)))
	j := jobNode(t, nodes, "job")
	diff(t, "at the limit", []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{}, true})
	diff(t, "at the limit: steps", stepLines(nodes, "job"), []string{entryFile + "|script|echo base"})

	nodes = renderNodes(parseText(extendsChain(maxExtendsDepth + 1)))
	j = jobNode(t, nodes, "job")
	diff(t, "beyond the limit", []any{j["extends_unresolved"], j["model_complete"]},
		[]any{[]any{fmt.Sprintf(".c%d", maxExtendsDepth+1)}, false})
	diff(t, "beyond the limit: steps", stepLines(nodes, "job"), []string{})
}

// Jobs that share a long default script multiply its steps: beyond the
// model limit the pipeline has a diagnostic and no node.
func TestModelLimit(t *testing.T) {
	t.Parallel()
	const lines = 5000
	jobs := parse.MaxModelNodes/lines + 1
	var b strings.Builder
	b.WriteString("default:\n  before_script:\n" + strings.Repeat("    - x\n", lines))
	for i := range jobs {
		fmt.Fprintf(&b, "j%d:\n  script: [x]\n", i)
	}
	out := parseText(b.String())
	diff(t, "nodes", len(out.Nodes), 0)
	diff(t, "diagnostics", diagLines(out), []string{"model_limit_exceeded|" + entryFile + "|the pipeline has too many jobs and steps"})
	diff(t, "unparsed", out.Unparsed, []parse.Unparsed{{
		Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep},
	}})
}

// The configured file size lowers the limit of the entry file and of every
// include, and never raises it.
func TestConfiguredFileSize(t *testing.T) {
	t.Parallel()
	const entry = "include: big.yml\njob:\n  script: [echo]\n"
	big := "#" + strings.Repeat("x", 200) + "\n"
	for _, tc := range []struct {
		name      string
		max, asks int64
		reason    string
	}{
		{"lowered", 100, 101, "false|parse_failed"},
		{"default", 0, parse.MaxFileBytes + 1, "true|"},
		{"never raised", 2 * parse.MaxFileBytes, parse.MaxFileBytes + 1, "true|"},
	} {
		var asked int64
		out := Parse(context.Background(), Input{
			Unit: testUnit, Path: entryFile, Data: []byte(entry), MaxFileBytes: tc.max,
			ReadFile: func(_ context.Context, _ string, limit int64) ([]byte, error) {
				asked = limit
				return []byte(big[:min(int64(len(big)), limit)]), nil
			},
		})
		diff(t, tc.name+": bytes asked for", asked, tc.asks)
		refs := refLines(pipelineNode(t, renderNodes(out))["includes"])
		if len(refs) != 1 || !strings.HasSuffix(refs[0], tc.reason) {
			t.Errorf("%s: includes = %v, want one ending in %s", tc.name, refs, tc.reason)
		}
	}
	out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(big), MaxFileBytes: 100})
	diff(t, "entry file: nodes", len(out.Nodes), 0)
	if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeFileTooLarge {
		t.Errorf("entry file: diagnostics = %+v, want one %s", out.Diagnostics, parse.CodeFileTooLarge)
	}
}

// A repeated key keeps its last value, and its warning reaches the caller
// with the file it is in.
func TestDuplicateKeysAreReported(t *testing.T) {
	t.Parallel()
	const dup = ":\n  image: alpine:1\n  image: alpine:2\n  script: [echo]\n"
	out := Parse(context.Background(), Input{
		Unit: testUnit, Path: entryFile, Data: []byte("include: ci/a.yml\nmain" + dup),
		ReadFile: func(context.Context, string, int64) ([]byte, error) { return []byte("other" + dup), nil },
	})
	got := []string{}
	for _, d := range out.Diagnostics {
		got = append(got, fmt.Sprintf("%s|%s:%d|%s", d.Code, d.Path, d.Line, d.Key))
	}
	diff(t, "diagnostics", got, []string{"duplicate_key|" + entryFile + ":4|/main/image", "duplicate_key|ci/a.yml:3|/other/image"})
	nodes := renderNodes(out)
	diff(t, "last value", []any{jobNode(t, nodes, "main")["image"], jobNode(t, nodes, "other")["image"]}, []any{"alpine:2", "alpine:2"})
}
