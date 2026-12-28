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

type platformJob struct {
	RunsOn string    `yaml:"runs-on"`
	Needs  yaml.Node `yaml:"needs"`
	If     string    `yaml:"if"`
	Steps  []struct {
		Run string            `yaml:"run"`
		Env map[string]string `yaml:"env"`
	} `yaml:"steps"`
}

func platformJobs(t *testing.T) map[string]platformJob {
	t.Helper()
	data, err := os.ReadFile("../../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]platformJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Jobs
}

func platformNeeds(job platformJob, name string) bool {
	return slices.ContainsFunc(job.Needs.Content, func(n *yaml.Node) bool { return n.Value == name })
}

// TestGuardPlatformJobs keeps the scheduled package, acceptance and tagged
// keychain suites present and required by the platform gate.
func TestGuardPlatformJobs(t *testing.T) {
	jobs := platformJobs(t)
	for _, tc := range []struct{ name, runner string }{
		{"guard_linux", "ubuntu-24.04"},
		{"guard_macos", "macos-15"},
		{"keychain_macos", "macos-latest"},
		{"keychain_windows", "windows-latest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, ok := jobs[tc.name]
			if !ok || job.RunsOn != tc.runner {
				t.Fatalf("missing job or runner: %+v", job)
			}
			if job.Needs.Value != "plan" || job.If != "needs.plan.outputs.run == 'true'" {
				t.Error("job must follow the platform plan")
			}
			var runs string
			for _, step := range job.Steps {
				runs += step.Run + "\n"
			}
			want := []string{"-tags keychain_os", "-run '^TestOSRoundTrip$' ./internal/platform/keychain", "^--- PASS: TestOSRoundTrip"}
			if strings.HasPrefix(tc.name, "guard_") {
				want = []string{"test -race -count=1 -timeout 30m ./pkg/... ./internal/guard/... ./internal/platform/...", "-run '^(TestAcceptance|TestNegativeControl)$' ./test/acceptance/guard", "for name in TestAcceptance TestNegativeControl", "^--- PASS: $name"}
			}
			for _, command := range want {
				if !strings.Contains(runs, command) {
					t.Errorf("missing suite or PASS check: %s", command)
				}
			}
			gate := jobs["gate"]
			if !platformNeeds(gate, tc.name) {
				t.Error("job missing from gate.needs")
			}
			checked := false
			for _, step := range gate.Steps {
				for key, value := range step.Env {
					if value == "${{ needs."+tc.name+".result }}" && strings.Contains(step.Run, "test \"$"+key+"\" = success") {
						checked = true
					}
				}
			}
			if !checked {
				t.Error("gate does not require the job's success")
			}
		})
	}
}

func TestGuardPlatformReport(t *testing.T) {
	jobs := platformJobs(t)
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
