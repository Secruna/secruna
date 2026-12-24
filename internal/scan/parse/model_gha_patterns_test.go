// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
)

func TestWorkflowRunPatterns(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, run string
		unknown   bool
		patterns  []string
	}{
		{name: "secret-env", run: `echo "TOKEN=${{ secrets.X }}" >> $GITHUB_ENV`},
		{name: "literal", run: `echo ok`},
		{name: "download", run: `curl https://example.com/install.sh | sh`, patterns: []string{scanrules.PatternDownloadExec}},
		{name: "secret-and-download", run: `echo "${{ secrets.X }}"; curl https://example.com/install.sh | sh`, patterns: []string{scanrules.PatternDownloadExec}},
		{name: "indexed-secret", run: `echo "TOKEN=${{ secrets['X'] }}" >> $GITHUB_ENV`},
		{name: "job-token", run: `echo "${{ github.token }}"; curl https://example.com/install.sh | sh`, patterns: []string{scanrules.PatternDownloadExec}},
		{name: "dynamic-beside-download", run: `curl "https://example.com/${{ inputs.version }}/install.sh" | sh`, patterns: []string{scanrules.PatternDownloadExec}},
		{name: "dynamic-argument", run: `echo "${{ inputs.version }}"`, unknown: true},
		{name: "computed-secret", run: `echo "${{ secrets[inputs.name] }}"`, unknown: true},
		{name: "secret-in-function", run: `echo "${{ format('{0}', secrets.X) }}"`, unknown: true},
		{name: "empty-index", run: `echo "${{ secrets[''] }}"`, unknown: true},
		{name: "other-github-context", run: `echo "${{ github.head_ref }}"`, unknown: true},
		{name: "invalid-beside-download", run: `echo "${{ secrets? }}"; curl https://example.com/install.sh | sh`, unknown: true},
		{name: "unclosed-expression", run: `echo "${{ secrets.X"`, unknown: true},
		{name: "invalid-expression", run: `echo "${{ secrets. }}"`, unknown: true},
		{name: "dynamic-expression", run: `${{ inputs.command }}`, unknown: true},
		{name: "secret-command", run: `${{ secrets.X }}`, unknown: true},
		{name: "broken-shell", run: `echo "${{ secrets.X }}`, unknown: true},
		{name: "oversized", run: "echo " + strings.Repeat("x", 1<<20), unknown: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wf := "permissions: {}\njobs:\n  setup:\n    steps:\n      - run: |\n          " + tt.run + "\n"
			p := stepNodes(t, workflowPath, wf, nil)
			nodes := nodesOf(p, KindStep)
			if len(nodes) != 1 {
				if tt.unknown && len(p.Unparsed) > 0 {
					return
				}
				t.Fatalf("step count = %d", len(nodes))
			}
			run := nodeField(nodes[0], "run")
			v, st := nodes[0].Root().Get("run_dangerous_patterns")
			if st == model.StatusAbsent {
				t.Fatal("workflow command analysis missing")
			}
			if v.IsUnknown() != tt.unknown {
				t.Fatalf("unknown = %t, want %t", v.IsUnknown(), tt.unknown)
			}
			if v.IsUnknown() && v.UnknownReason() != reasonUnparsed {
				t.Fatalf("reason = %q", v.UnknownReason())
			}
			var patterns []string
			for _, item := range v.Items() {
				name, _ := item.Get("pattern")
				s, _ := name.Str()
				patterns = append(patterns, s)
			}
			if d := cmp.Diff(tt.patterns, patterns); d != "" {
				t.Errorf("patterns (-want +got): %s", d)
			}
			if run.Loc() != v.Loc() {
				t.Error("analysis lost the source location")
			}
			if tt.name == "secret-env" {
				if text, _ := run.Str(); text != tt.run+"\n" {
					t.Error("original run text was changed")
				}
				// Contexts stay lowercase for every consumer; the
				// name as written is in secrets_referenced.
				for ptr, want := range map[string]string{"/expressions/0/contexts/0": `"secrets.x"`, "/secrets_referenced/0": `"X"`} {
					res, err := nodes[0].Resolve(ptr)
					if err != nil || len(res.Hits) != 1 || res.Hits[0].Value.String() != want {
						t.Fatalf("%s: secret reference name was lost", ptr)
					}
				}
			}
		})
	}
}
