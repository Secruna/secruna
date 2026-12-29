// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	// planRuns is the condition of the jobs and steps that run whenever the job plan says so.
	planRuns = "needs.plan.outputs.run == 'true'"
	// guardGateStep is the step of the job gate that requires the success of the Guard and keychain jobs.
	guardGateStep = "The Guard and keychain jobs passed whenever the macOS and Windows jobs ran"
	// acceptanceScript and keychainScript require the PASS lines too: an empty selection exits 0.
	acceptanceScript = `set -euo pipefail
log="$RUNNER_TEMP/guard-acceptance.log"
tools/go test -count=1 -timeout 20m -v -run '^(TestAcceptance|TestNegativeControl)$' ./test/acceptance/guard 2>&1 | tee "$log"
for name in TestAcceptance TestNegativeControl; do
  if ! grep -qE "^--- PASS: $name \\(" "$log"; then
    echo "Required $name pass evidence is missing."
    exit 1
  fi
done
`
	keychainScript = ` test -tags keychain_os -count=1 -v -run '^TestOSRoundTrip$' ./internal/platform/keychain 2>&1 | tee "$log"
if ! grep -qE '^--- PASS: TestOSRoundTrip \(' "$log"; then
  echo "Required TestOSRoundTrip pass evidence is missing."
  exit 1
fi
`
	keychainStart = "set -euo pipefail\nlog=\"$RUNNER_TEMP/keychain.log\"\n"
)

type platformStep struct {
	Name            string            `yaml:"name"`
	If              string            `yaml:"if"`
	Run             string            `yaml:"run"`
	Env             map[string]string `yaml:"env"`
	ContinueOnError any               `yaml:"continue-on-error"`
}

type platformJob struct {
	RunsOn          string         `yaml:"runs-on"`
	Needs           yaml.Node      `yaml:"needs"`
	If              string         `yaml:"if"`
	Steps           []platformStep `yaml:"steps"`
	ContinueOnError any            `yaml:"continue-on-error"`
}

// guardJob is a job of platforms.yml that the platform gate requires, with the name and script of each step that
// carries its evidence.
type guardJob struct {
	name, runner string
	steps        []platformStep
}

func guardJobs() []guardJob {
	guard := []platformStep{
		{Name: "Guard: package suites with the race detector", Run: "tools/go test -race -count=1 -timeout 30m ./pkg/... ./internal/guard/... ./internal/platform/..."},
		{Name: "Guard: acceptance suite against the built binary", Run: acceptanceScript},
	}
	return []guardJob{
		{"guard_linux", "ubuntu-24.04", guard},
		{"guard_macos", "macos-26", guard},
		{"keychain_macos", "macos-latest", []platformStep{{Name: "Keychain: round trip through the login keychain", Run: keychainStart + "tools/go" + keychainScript}}},
		{"keychain_windows", "windows-latest", []platformStep{{Name: "Keychain: round trip through the Credential Manager", Run: keychainStart + "go" + keychainScript}}},
	}
}

func platformsText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func platformJobs(t *testing.T, text string) map[string]platformJob {
	t.Helper()
	var doc struct {
		Jobs map[string]platformJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Jobs
}

func platformNeeds(job platformJob, name string) bool {
	return slices.ContainsFunc(job.Needs.Content, func(n *yaml.Node) bool { return n.Value == name })
}

// guardJobProblems lists what lets a failure of the job pass the platform gate.
func guardJobProblems(jobs map[string]platformJob, want guardJob) []string {
	job, ok := jobs[want.name]
	if !ok {
		return []string{"the job is missing"}
	}
	var problems []string
	report := func(ok bool, problem string) {
		if !ok {
			problems = append(problems, problem)
		}
	}
	report(job.RunsOn == want.runner, "the job runs on "+job.RunsOn)
	report(job.Needs.Value == "plan" && job.If == planRuns, "the job does not follow the platform plan")
	report(job.ContinueOnError == nil, "the job continues on error")
	// required returns the only step of the name, which must run on the condition and must not continue on error.
	required := func(steps []platformStep, name, condition string) platformStep {
		steps = slices.DeleteFunc(slices.Clone(steps), func(s platformStep) bool { return s.Name != name })
		if len(steps) != 1 {
			report(false, name+": not exactly one such step")
			return platformStep{}
		}
		report(steps[0].If == condition, name+": the step runs on the condition "+steps[0].If)
		report(steps[0].ContinueOnError == nil, name+": the step continues on error")
		return steps[0]
	}
	for _, step := range want.steps {
		report(required(job.Steps, step.Name, "").Run == step.Run, step.Name+": the script differs from the one this test expects")
	}
	gate := jobs["gate"]
	report(platformNeeds(gate, want.name), "the job is absent from gate needs")
	results, script := required(gate.Steps, guardGateStep, planRuns), "set -eu\n"
	for _, each := range guardJobs() {
		script += `test "$` + strings.ToUpper(each.name) + "\" = success\n"
	}
	report(results.Env[strings.ToUpper(want.name)] == "${{ needs."+want.name+".result }}", "the gate does not read the result of the job")
	report(results.Run == script, "the gate does not require the success of the job")
	return problems
}

// suiteCommand returns the line of the step's script that runs its suite.
func suiteCommand(step platformStep) string {
	for line := range strings.Lines(step.Run) {
		if strings.Contains(line, "go test ") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// TestGuardPlatformJobs keeps the scheduled package, acceptance and tagged keychain suites present and required by
// the platform gate, and proves that a deleted job and each way to make a job non-blocking are reported.
func TestGuardPlatformJobs(t *testing.T) {
	text := platformsText(t)
	const (
		tolerated = "continue-on-error: ${{ true }}\n"
		off       = "if: github.event_name == 'schedule'\n"
		plan      = "    needs: plan\n"
		gateStep  = "      - name: " + guardGateStep + "\n"
	)
	// An edit replaces the first old text after the header of the job; without an old text it renames the job.
	type edit struct{ name, job, old, replacement string }
	for _, want := range guardJobs() {
		result := `test "$` + strings.ToUpper(want.name) + `" = success`
		edits := []edit{
			{"job deleted", want.name, "", ""},
			{"job on another runner", want.name, "runs-on: " + want.runner, "runs-on: ubuntu-latest"}, // a comment may follow
			{"job without the plan", want.name, plan, ""},
			{"job switched off", want.name, "if: " + planRuns + "\n", off},
			{"job tolerated", want.name, plan, plan + "    " + tolerated},
			{"absent from gate needs", "gate", ", " + want.name, ""},
			{"result dropped", "gate", result, "true"},
			{"result swallowed", "gate", result, result + " || true"},
			{"result not read", "gate", "${{ needs." + want.name + ".result }}", "success"},
			{"result step switched off", "gate", gateStep + "        if: " + planRuns + "\n", gateStep + "        " + off},
			{"result step tolerated", "gate", gateStep, gateStep + "        " + tolerated},
			{"result errors ignored", "gate", "          set -eu\n", "          set +e\n"},
		}
		for _, step := range want.steps {
			header, command := "      - name: \""+step.Name+"\"\n", suiteCommand(step)
			edits = append(edits,
				edit{step.Name + ": switched off", want.name, header, header + "        " + off},
				edit{step.Name + ": tolerated", want.name, header, header + "        " + tolerated},
				edit{step.Name + ": failure swallowed", want.name, command, command + " || true"},
				edit{step.Name + ": commented out", want.name, command, "# " + command},
			)
			if strings.Contains(step.Run, "exit 1") {
				edits = append(edits,
					edit{step.Name + ": missing pass accepted", want.name, "exit 1\n", "exit 0\n"},
					edit{step.Name + ": errors ignored", want.name, "set -euo pipefail\n", "set +e\n"},
				)
			}
		}
		t.Run(want.name, func(t *testing.T) {
			for _, problem := range guardJobProblems(platformJobs(t, text), want) {
				t.Error(problem)
			}
			for _, e := range edits {
				t.Run(e.name, func(t *testing.T) {
					header := "\n  " + e.job + ":\n"
					before, after, ok := strings.Cut(text, header)
					if !ok || !strings.Contains(after, e.old) {
						t.Fatalf("the job %s does not contain %q", e.job, e.old)
					}
					if e.old == "" {
						header = "\n  renamed:\n"
					}
					broken := before + header + strings.Replace(after, e.old, e.replacement, 1)
					if len(guardJobProblems(platformJobs(t, broken), want)) == 0 {
						t.Error("the change is not reported")
					}
				})
			}
		})
	}
}

func TestGuardPlatformReport(t *testing.T) {
	jobs := platformJobs(t, platformsText(t))
	report, ok := jobs["report"]
	if !ok {
		t.Fatal("missing weekly failure report")
	}
	for _, name := range []string{"guard_linux", "guard_macos", "keychain_macos", "keychain_windows"} {
		if !platformNeeds(report, name) {
			t.Errorf("report.needs omits %s", name)
		}
		found := false
		for _, step := range report.Steps {
			for key, value := range step.Env {
				if value == "${{ needs."+name+".result }}" && strings.Contains(step.Run, name+": $"+key) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("report omits result of %s", name)
		}
	}
	for _, step := range report.Steps {
		if strings.Contains(step.Run, "failed on macOS or Windows") {
			t.Error("report misattributes Linux or keychain failures")
		}
	}
}

// keychainRoundTrip checks the source of the keychain round trip that only the hosted keychain jobs compile: the tag
// keychain_os selects it on macOS and Windows, nothing selects it without the tag, and it declares TestOSRoundTrip
// and skips nothing.
func keychainRoundTrip(src string) error {
	file, err := parser.ParseFile(token.NewFileSet(), "os_roundtrip_test.go", src, parser.ParseComments)
	if err != nil {
		return err
	}
	var build constraint.Expr
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if group.Pos() < file.Package && constraint.IsGoBuild(comment.Text) {
				if build, err = constraint.Parse(comment.Text); err != nil {
					return err
				}
			}
		}
	}
	if build == nil {
		return fmt.Errorf("no build constraint")
	}
	for _, goos := range []string{"darwin", "windows"} {
		for _, tagged := range []bool{true, false} {
			if build.Eval(func(tag string) bool { return tag == goos || tagged && tag == "keychain_os" }) != tagged {
				return fmt.Errorf("on %s with keychain_os=%t the constraint gives %t", goos, tagged, !tagged)
			}
		}
	}
	declared, skips := false, false
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			declared = declared || n.Recv == nil && n.Name.Name == "TestOSRoundTrip"
		case *ast.SelectorExpr:
			skips = skips || slices.Contains([]string{"Skip", "Skipf", "SkipNow"}, n.Sel.Name)
		}
		return true
	})
	if !declared || skips {
		return fmt.Errorf("TestOSRoundTrip declared=%t, skips=%t", declared, skips)
	}
	return nil
}

// TestKeychainRoundTripSource fails on every change when the round trip is deleted, renamed, retagged or skipped:
// the test itself runs only in the hosted keychain jobs, so the required-tests gate cannot list it.
func TestKeychainRoundTripSource(t *testing.T) {
	raw, err := os.ReadFile("../../../internal/platform/keychain/os_roundtrip_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if err := keychainRoundTrip(src); err != nil {
		t.Fatal(err)
	}
	const tags = "//go:build keychain_os && (darwin || windows)"
	for name, edit := range map[string][2]string{
		"renamed":         {"func TestOSRoundTrip(", "func TestOther("},
		"skipped":         {"ctx := context.Background()", "ctx := context.Background()\n\tt.Skip()"},
		"no constraint":   {tags, ""},
		"no tag":          {tags, "//go:build darwin || windows"},
		"other tag":       {tags, "//go:build keychain && (darwin || windows)"},
		"without Windows": {tags, "//go:build keychain_os && darwin"},
		"without macOS":   {tags, "//go:build keychain_os && windows"},
		"not Go":          {"package keychain", "keychain"},
	} {
		t.Run(name, func(t *testing.T) {
			broken := strings.Replace(src, edit[0], edit[1], 1)
			if broken == src {
				t.Fatalf("the source does not contain %q", edit[0])
			}
			if keychainRoundTrip(broken) == nil {
				t.Fatal("accepted")
			}
		})
	}
}
