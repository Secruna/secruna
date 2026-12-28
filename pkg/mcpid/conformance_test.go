// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	ciWorkflow     = "../../.github/workflows/ci.yml"
	pythonRef      = "../../tools/gen/mcpid_ref.py"
	conformanceJob = "mcpid-conformance"

	pythonCheck  = "python3 tools/gen/mcpid_ref.py --check"
	goVectorTest = "go test -count=1 -run '^TestVectors$' -v ./pkg/mcpid"

	// mismatchMessage is what the reference prints when a vector file differs from its computation:
	// the name of the file, which is vectors.json for the file argument too, and mismatchText.
	mismatchMessage = "vectors.json" + mismatchText
	mismatchText    = " differs from the reference computation"

	// negativeControl requires the mismatch outcome: exit code 1 and the mismatch message as a
	// whole line of stderr. A crash of the script also exits with 1, but prints a traceback.
	// testdata/conformance/mcpid/reference_test.py executes this script of the workflow.
	negativeControl = `sed '1,/"canonical": "{/s/"canonical": "{/"canonical": "[/' testdata/conformance/mcpid/vectors.json > "$RUNNER_TEMP/broken.json"
cmp -s testdata/conformance/mcpid/vectors.json "$RUNNER_TEMP/broken.json" && exit 1
code=0
` + pythonCheck + ` "$RUNNER_TEMP/broken.json" 2> "$RUNNER_TEMP/broken.err" || code=$?
cat "$RUNNER_TEMP/broken.err"
test "$code" -eq 1
grep -qxF '` + mismatchMessage + `' "$RUNNER_TEMP/broken.err"
`
)

// conformanceScripts returns the scripts that the job runs, in this order and with nothing else.
func conformanceScripts() []string {
	return []string{"python3 --version\n" + pythonCheck + "\n", goVectorTest, negativeControl}
}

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
	for _, want := range []string{
		`"testdata" / "conformance" / "mcpid" / "vectors.json"`,
		`"testdata" / "conformance" / "mcpid" / "random.json"`,
		`targets = [("vectors.json", Path(rest[0]), render_vectors())]`,
		`print(f"{name}` + mismatchText + `", file=sys.stderr)`,
	} {
		if !strings.Contains(string(ref), want) {
			t.Errorf("the Python reference does not contain %s", want)
		}
	}
	// The Go step selects the vector test by name and go test passes when no test matches, so a
	// rename must fail here (at compile time) and not leave a job that tests nothing.
	_ = TestVectors
}

// TestNegativeControlConformanceJob is the test of the job check: a workflow whose job is
// missing, no longer runs one of its commands, runs them in another order or ignores a failure
// must be reported.
func TestNegativeControlConformanceJob(t *testing.T) {
	t.Parallel()
	workflow := readWorkflow(t)
	const header = "\n  " + conformanceJob + ":\n"
	at := strings.Index(workflow, header)
	if at < 0 {
		t.Fatalf("ci.yml has no job %s", conformanceJob)
	}
	// An edit is a list of (old, new) pairs; each is applied once, from the start of the job on.
	for name, edit := range map[string][]string{
		"job renamed":            {header, "\n  mcpid-other:\n"},
		"Python check removed":   {pythonCheck + "\n", "true\n"},
		"Python check commented": {pythonCheck + "\n", "# " + pythonCheck + "\n"},
		"Python check only in a YAML comment": {
			"        run: |\n          python3 --version\n          " + pythonCheck + "\n",
			"        # " + pythonCheck + "\n        run: echo ok\n",
		},
		"Python check only in a step name": {
			"- name: Python reference over testdata/conformance/mcpid/vectors.json\n", "- name: " + pythonCheck + "\n",
			"          " + pythonCheck + "\n", "",
		},
		"Python failure ignored":  {pythonCheck + "\n", pythonCheck + " || true\n"},
		"Go test removed":         {goVectorTest, "true"},
		"Go test selects nothing": {"^TestVectors$", "^TestNope$"},
		"Go failure ignored":      {goVectorTest, goVectorTest + " || true"},
		"steps swapped": {
			pythonCheck + "\n", goVectorTest + "\n",
			"run: " + goVectorTest, "run: " + pythonCheck,
		},
		"negative control removed":          {pythonCheck + ` "$RUNNER_TEMP/broken.json"`, "true"},
		"negative control accepts any code": {`test "$code" -eq 1`, `test "$code" -ne 0`},
		"negative control accepts a crash":  {"grep -qxF", "true"},
		"job conditional":                   {"    timeout-minutes:", "    if: false\n    timeout-minutes:"},
		"job failure ignored":               {"    timeout-minutes:", "    continue-on-error: true\n    timeout-minutes:"},
		"step conditional":                  {"        run: go test", "        if: false\n        run: go test"},
		"step failure ignored":              {"        run: go test", "        continue-on-error: true\n        run: go test"},
		"step in another shell":             {"        run: go test", "        shell: echo {0}\n        run: go test"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			job := workflow[at:]
			for pair := range slices.Chunk(edit, 2) {
				edited := strings.Replace(job, pair[0], pair[1], 1)
				if edited == job {
					t.Fatalf("the job does not contain %q", pair[0])
				}
				job = edited
			}
			broken := workflow[:at] + job
			// The job must be reported for what it does, not because the edit broke the YAML.
			if err := yaml.Unmarshal([]byte(broken), new(map[string]any)); err != nil {
				t.Fatalf("the edited workflow does not parse: %v", err)
			}
			if len(conformanceJobProblems(broken)) == 0 {
				t.Error("the broken job was not detected")
			}
		})
	}
	for name, broken := range map[string]string{
		"empty workflow": "",
		"not YAML":       "jobs: [",
		"default shell":  "defaults: {run: {shell: 'echo {0}'}}\n" + workflow,
	} {
		if len(conformanceJobProblems(broken)) == 0 {
			t.Errorf("%s: not detected", name)
		}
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

// conformanceJobProblems returns what is wrong with the job mcpid-conformance of a workflow. The
// workflow is parsed, so that a command counts only as the script of a run step. A job or step
// key that is not expected (if, continue-on-error, shell, env, needs) is a problem, because it can
// skip the job, hide a failure or change what a script does.
func conformanceJobProblems(workflow string) []string {
	var parsed struct {
		Defaults any                       `yaml:"defaults"`
		Jobs     map[string]map[string]any `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(workflow), &parsed); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	job := parsed.Jobs[conformanceJob]
	if job == nil {
		return []string{"ci.yml has no job " + conformanceJob}
	}
	problems := unexpectedKeys("the job", job, "name", "runs-on", "timeout-minutes", "permissions", "steps")
	if parsed.Defaults != nil {
		problems = append(problems, "ci.yml sets defaults, which can change the shell of a step")
	}
	var scripts []string
	steps, _ := job["steps"].([]any)
	for i, raw := range steps {
		step, _ := raw.(map[string]any)
		where := fmt.Sprintf("step %d", i+1)
		script, runs := step["run"]
		if !runs {
			problems = append(problems, unexpectedKeys(where, step, "name", "uses", "with")...)
			continue
		}
		problems = append(problems, unexpectedKeys(where, step, "name", "run")...)
		scripts = append(scripts, fmt.Sprint(script))
	}
	if want := conformanceScripts(); !slices.Equal(scripts, want) {
		problems = append(problems, fmt.Sprintf("the job runs the scripts\n%q\nwant\n%q", scripts, want))
	}
	return problems
}

// unexpectedKeys returns one problem for each key of m that is not in allowed, in sorted order.
func unexpectedKeys(where string, m map[string]any, allowed ...string) []string {
	var problems []string
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if !slices.Contains(allowed, key) {
			problems = append(problems, where+" has the unexpected key "+key)
		}
	}
	return problems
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
