// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy/gen"
	"github.com/secruna/secruna/pkg/schema"
)

// evaluationBudget is the p95 of one rule evaluation with the 200-rule policy (NFR-3.1, PR-37).
const evaluationBudget = 5 * time.Millisecond

// benchSubjects are the actions of the benchmark, forty of them in a fixed order: shell
// commands of one and of two segments, file writes and reads, MCP calls and fetches, so that
// every rule family of the generated policy has candidates.
func benchSubjects() []Subject {
	programs := gen.Programs()
	out := make([]Subject, 0, 40)

	for i := range 40 {
		a := action.Action{Client: "claude-code", Session: schema.Session{Mode: "interactive"}}
		s := Subject{Now: nov23()}

		switch i % 8 {
		case 0, 1, 2:
			p := programs[i%len(programs)]
			a = shell(p+" push --force origin main", "publish", []string{"network"},
				schema.Segment{Program: p, Subcommand: "push", Class: "publish", Tags: []string{"network"}})
			a.Hosts = []schema.HostRef{{Host: "git.example.com", Scheme: "ssh"}}
			s.Args = [][]string{{"push", "--force", "origin", "main"}}
		case 3:
			a = shell("ls -la && rm -rf build-3", "local", nil,
				schema.Segment{Program: "ls", Class: "read"}, schema.Segment{Program: "rm", Class: "local"})
			a.Paths = []schema.PathRef{ref("/home/alice/proj/build-3", "write", true)}
			s.Args = [][]string{{"-la"}, {"-rf", "build-3"}}
		case 4:
			a.Kind, a.NativeTool = "file_write", "Write"
			a.Paths = []schema.PathRef{ref(fmt.Sprintf("/home/alice/proj/area-%02d/main.go", i%20), "write", true)}
		case 5:
			a.Kind, a.NativeTool = "file_read", "Read"
			a.Paths = []schema.PathRef{ref("/home/alice/.config/app/server.key", "read", true)}
		case 6:
			a.Kind = "mcp_call"
			a.MCP = &schema.ActionMCP{
				Server: gen.Server(i % 50), Tool: []string{"query", "delete_item"}[i/8%2],
				ArgKeys: []string{"id", "sql"}, Args: json.RawMessage(`{"sql":"DROP TABLE t3","id":"7"}`),
			}
		case 7:
			a.Kind = "net_fetch"
			a.Hosts = []schema.HostRef{{Host: fmt.Sprintf("api-%02d.example.com", i%gen.HostSets), Scheme: "https"}}
		}

		a.Fingerprint = pushPrint
		s.Action = &a
		out = append(out, s)
	}

	return out
}

// benchPolicy is the generated policy of 200 rules, 20 scopes and 50 MCP servers as the one
// document of the organisation, merged for the Linux device of the tests.
func benchPolicy(tb testing.TB) *Effective {
	tb.Helper()

	doc, err := Parse(gen.Policy(200, 20, 50), Options{File: "benchmark.json", Layer: LayerOrg})
	if err != nil {
		tb.Fatalf("Parse: %v", err)
	}

	return Merge([]Source{{Doc: doc}}, MergeOptions{})
}

// percentile is the nearest-rank percentile of sorted samples.
func percentile(sorted []time.Duration, p int) time.Duration {
	return sorted[max((len(sorted)*p+99)/100, 1)-1]
}

// BenchmarkEvaluate200: acceptance criterion 2. One evaluation of the 200-rule policy, read
// from its encoded compiled form, with the percentiles over all evaluations of the run. The
// durations are read from the timer of the benchmark. A p95 above the budget fails.
func BenchmarkEvaluate200(b *testing.B) {
	c := decoded(b, benchPolicy(b))
	subjects := benchSubjects()

	// One pass before the samples, so that they leave out the first use of each code path.
	// Nothing is cached between evaluations: a regular expression or glob of a rule is
	// compiled when the rule is matched, in every sample.
	for _, s := range subjects {
		c.Evaluate(s)
	}

	samples := make([]time.Duration, 0, b.N)

	b.ReportAllocs()
	b.ResetTimer()

	for i := range b.N {
		start := b.Elapsed()
		d := c.Evaluate(subjects[i%len(subjects)])
		samples = append(samples, b.Elapsed()-start)

		if d.PolicyHash == "" {
			b.Fatal("the record has no policy_hash: the policy was not evaluated")
		}
	}

	b.StopTimer()
	slices.Sort(samples)

	p95 := percentile(samples, 95)
	b.ReportMetric(float64(percentile(samples, 50).Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")
	b.ReportMetric(float64(percentile(samples, 99).Microseconds())/1000, "p99-ms")

	if p95 > evaluationBudget {
		b.Fatalf("p95 = %s per evaluation, budget %s (NFR-3.1)", p95, evaluationBudget)
	}
}
