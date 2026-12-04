// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

const (
	ciWorkflow   = "../../.github/workflows/ci.yml"
	pythonRef    = "../../tools/gen/mcpid_ref.py"
	pythonCheck  = "python3 tools/gen/mcpid_ref.py --check"
	goVectorTest = "./pkg/mcpid"
)

// TestConformanceJob: ci.yml has the job mcpid-conformance (scan-engine §8.4), and the job
// runs both the Python reference and the Go vector test over the one vector file, plus the
// negative control that a vector file with one changed byte fails the Python check.
func TestConformanceJob(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	job := jobBlock(string(raw), "mcpid-conformance")
	if job == "" {
		t.Fatal("ci.yml has no job mcpid-conformance")
	}
	for _, want := range []string{
		pythonCheck + "\n",
		"go test -count=1 -run '^TestVectors$' -v " + goVectorTest,
		"! " + pythonCheck + ` "$RUNNER_TEMP/broken.json"`,
	} {
		if !strings.Contains(job, want) {
			t.Errorf("job mcpid-conformance does not run %q", want)
		}
	}
	if strings.Contains(job, "continue-on-error") || strings.Contains(job, "if:") {
		t.Error("job mcpid-conformance can be skipped or ignored")
	}
	ref, err := os.ReadFile(pythonRef)
	if err != nil {
		t.Fatalf("read the Python reference: %v", err)
	}
	if !strings.Contains(string(ref), `"testdata" / "conformance" / "mcpid" / "vectors.json"`) {
		t.Error("the Python reference does not check testdata/conformance/mcpid/vectors.json")
	}
}

// jobBlock returns the lines of one job of a workflow (job keys at two-space indentation), or "".
func jobBlock(workflow, id string) string {
	start := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(id) + `:\s*$`).FindStringIndex(workflow)
	if start == nil {
		return ""
	}
	rest := workflow[start[1]:]
	if next := regexp.MustCompile(`(?m)^  [A-Za-z0-9_-]+:\s*$`).FindStringIndex(rest); next != nil {
		rest = rest[:next[0]]
	}
	return rest
}

// TestNegativeControlOneByte is the test of the vector test: changing one byte of the
// canonical form or of the launch_id of any vector must be reported as a mismatch.
func TestNegativeControlOneByte(t *testing.T) {
	t.Parallel()
	for _, v := range loadVectors(t).LaunchID {
		e, c := v.entry()
		got, err := LaunchID(e, c)
		if err != nil {
			t.Fatalf("%s: LaunchID: %v", v.ID, err)
		}
		if m := vectorMismatches(got, v); len(m) != 0 {
			t.Fatalf("%s: the unchanged vector already mismatches: %v", v.ID, m)
		}
		canon := v
		canon.Canonical = flipByte(v.Canonical)
		id := v
		id.LaunchID = flipByte(v.LaunchID)
		if len(vectorMismatches(got, canon)) == 0 || len(vectorMismatches(got, id)) == 0 {
			t.Errorf("%s: a one-byte change of the vector was not detected", v.ID)
		}
	}
}

func flipByte(s string) string {
	b := []byte(s)
	b[len(b)/2] ^= 0x01
	return string(b)
}

// TestDocAlgorithmChange: doc.go states that a change of the algorithm is a new version sl2,
// never a silent change of sl1.
func TestDocAlgorithmChange(t *testing.T) {
	t.Parallel()
	f, err := parser.ParseFile(token.NewFileSet(), "doc.go", nil, parser.ParseComments|parser.PackageClauseOnly)
	if err != nil {
		t.Fatalf("parse doc.go: %v", err)
	}
	doc := strings.Join(strings.Fields(f.Doc.Text()), " ")
	for _, want := range []string{"sl2", "never a silent change"} {
		if !strings.Contains(doc, want) {
			t.Errorf("package documentation does not say %q", want)
		}
	}
}
