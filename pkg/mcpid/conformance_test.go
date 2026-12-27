// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"go/parser"
	"go/token"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	ciWorkflow   = "../../.github/workflows/ci.yml"
	pythonRef    = "../../tools/gen/mcpid_ref.py"
	pythonCheck  = "python3 tools/gen/mcpid_ref.py --check"
	goVectorTest = "go test -count=1 -run '^TestVectors$' -v ./pkg/mcpid"
)

// TestConformanceJob: ci.yml has the job mcpid-conformance (scan-engine §8.4), and the job
// runs both the Python reference and the Go vector test over the one vector file, plus the
// negative control that a vector file with one changed byte fails the Python check.
func TestConformanceJob(t *testing.T) {
	t.Parallel()
	for _, p := range conformanceJobProblems(readWorkflow(t)) {
		t.Error(p)
	}
	ref, err := os.ReadFile(pythonRef)
	if err != nil {
		t.Fatalf("read the Python reference: %v", err)
	}
	for _, file := range []string{"vectors.json", "random.json"} {
		if !strings.Contains(string(ref), `"testdata" / "conformance" / "mcpid" / "`+file+`"`) {
			t.Errorf("the Python reference does not check testdata/conformance/mcpid/%s", file)
		}
	}
	// The Go step selects the vector test by name and go test passes when no test matches, so a
	// rename must fail here (at compile time) and not leave a job that tests nothing.
	_ = TestVectors
}

// TestNegativeControlConformanceJob is the test of the job check: a workflow whose job is
// missing, no longer runs one of its commands or ignores a failure must be reported.
func TestNegativeControlConformanceJob(t *testing.T) {
	t.Parallel()
	workflow := readWorkflow(t)
	job := jobBlock(workflow, "mcpid-conformance")
	for name, edit := range map[string][2]string{
		"job renamed":              {"  mcpid-conformance:\n", "  mcpid-other:\n"},
		"Python check removed":     {pythonCheck + "\n", "true\n"},
		"Python check commented":   {pythonCheck + "\n", "# " + pythonCheck + "\n"},
		"Python failure ignored":   {pythonCheck + "\n", pythonCheck + " || true\n"},
		"Go test removed":          {goVectorTest, "true"},
		"Go test selects nothing":  {"^TestVectors$", "^TestNope$"},
		"Go failure ignored":       {goVectorTest, goVectorTest + " || true"},
		"negative control removed": {"! " + pythonCheck, pythonCheck},
		"job conditional":          {"    timeout-minutes:", "    if: false\n    timeout-minutes:"},
		"job failure ignored":      {"    timeout-minutes:", "    continue-on-error: true\n    timeout-minutes:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var broken string
			if name == "job renamed" {
				broken = strings.Replace(workflow, edit[0], edit[1], 1)
			} else {
				broken = strings.Replace(workflow, job, strings.Replace(job, edit[0], edit[1], 1), 1)
			}
			if broken == workflow {
				t.Fatalf("the workflow does not contain %q", edit[0])
			}
			if len(conformanceJobProblems(broken)) == 0 {
				t.Error("the broken job was not detected")
			}
		})
	}
}

func readWorkflow(tb testing.TB) string {
	tb.Helper()
	raw, err := os.ReadFile(ciWorkflow)
	if err != nil {
		tb.Fatalf("read workflow: %v", err)
	}
	return string(raw)
}

// conformanceJobProblems returns what is wrong with the job mcpid-conformance of a workflow. A
// command must be a whole line, so that a commented command or an appended "|| true" is reported.
func conformanceJobProblems(workflow string) []string {
	job := jobBlock(workflow, "mcpid-conformance")
	if job == "" {
		return []string{"ci.yml has no job mcpid-conformance"}
	}
	var lines, problems []string
	for line := range strings.Lines(job) {
		line = strings.TrimPrefix(strings.TrimSpace(line), "- ")
		lines = append(lines, strings.TrimPrefix(line, "run: "))
		if strings.HasPrefix(line, "if:") || strings.HasPrefix(line, "continue-on-error:") {
			problems = append(problems, "job mcpid-conformance can be skipped or ignored: "+line)
		}
	}
	for _, want := range []string{pythonCheck, goVectorTest, "! " + pythonCheck + ` "$RUNNER_TEMP/broken.json"`} {
		if !slices.Contains(lines, want) {
			problems = append(problems, "job mcpid-conformance does not run "+want)
		}
	}
	return problems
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
// canonical form or of a hash of any launch_id, random or surface vector must be reported as a mismatch.
func TestNegativeControlOneByte(t *testing.T) {
	t.Parallel()
	for _, v := range slices.Concat(loadVectors(t).LaunchID, loadVectorFile(t, randomPath).LaunchID) {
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
	for _, v := range loadVectors(t).Surface {
		got, err := SurfaceHash(v.input())
		if err != nil {
			t.Fatalf("%s: SurfaceHash: %v", v.ID, err)
		}
		if m := surfaceMismatches(got, v); len(m) != 0 {
			t.Fatalf("%s: the unchanged vector already mismatches: %v", v.ID, m)
		}
		canon, hash := v, v
		canon.Canonical = flipByte(v.Canonical)
		hash.SurfaceHash = flipByte(v.SurfaceHash)
		if len(surfaceMismatches(got, canon)) == 0 || len(surfaceMismatches(got, hash)) == 0 {
			t.Errorf("%s: a one-byte change of the vector was not detected", v.ID)
		}
		for name, h := range v.ToolHashes {
			tool := v
			tool.ToolHashes = maps.Clone(v.ToolHashes)
			tool.ToolHashes[name] = flipByte(h)
			if len(surfaceMismatches(got, tool)) == 0 {
				t.Errorf("%s: a one-byte change of the tool_hash of %s was not detected", v.ID, name)
			}
		}
	}
}

func flipByte(s string) string {
	b := []byte(s)
	b[len(b)/2] ^= 0x01
	return string(b)
}

// TestDocAlgorithmChange: doc.go states that a change of the algorithm is a new version sl2,
// never a silent change of sl1, and does not call the implemented surface hashes future work.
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
	if strings.Contains(doc, "arrive with") {
		t.Error("package documentation still announces surface_hash and tool_hash as future work")
	}
}
