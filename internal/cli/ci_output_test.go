// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/pkg/schema"
)

func TestCIOutputSelectionDeterministic(t *testing.T) {
	for _, format := range []string{"codequality", "junit"} {
		t.Run(format, func(t *testing.T) {
			var first []byte
			for range 2 {
				root := t.TempDir()
				materialise(t, root)
				file := filepath.Join(t.TempDir(), "report")
				var out, stderr bytes.Buffer
				args := []string{"scan", root, "--output", format + "=" + file, "--deterministic", "--today", "2027-01-15", "--fail-on", "high", "--rule", "SCN-101", "--rule", "SCN-501", "--skip-rule", "SCN-704"}
				code := cli.Run(context.Background(), args, &out, &stderr, cli.Build{Version: "0.1.0"})
				if code != cli.ExitOK && code != cli.ExitFindings {
					t.Fatalf("exit %d: %s", code, &stderr)
				}
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if out.Len() != 0 {
					t.Fatal("file output reached stdout")
				}
				if format == "codequality" {
					var entries []map[string]any
					if err := json.Unmarshal(data, &entries); err != nil || len(entries) == 0 {
						t.Fatal("no Code Quality findings")
					}
				} else {
					var doc struct {
						Suites []struct {
							Cases []struct {
								Name     string     `xml:"name,attr"`
								Skipped  *struct{}  `xml:"skipped"`
								Failures []struct{} `xml:"failure"`
							} `xml:"testcase"`
						} `xml:"testsuite"`
					}
					if err := xml.Unmarshal(data, &doc); err != nil {
						t.Fatal(err)
					}
					if len(doc.Suites) != 1 || len(doc.Suites[0].Cases) != 3 {
						t.Fatal("JUnit rule selection differs")
					}
					for _, c := range doc.Suites[0].Cases {
						if c.Name == "SCN-704" && c.Skipped == nil {
							t.Fatal("skipped rule passed")
						}
					}
				}
				if first != nil && !bytes.Equal(first, data) {
					t.Fatal("deterministic CLI bytes differ")
				}
				first = data
			}
		})
	}
}

func TestCIOutputMultiUnitPathsAndThreshold(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	materialise(t, a)
	materialise(t, b)
	root := openRoot(t, b)
	config := filepath.Join(".git", "config")
	data, err := root.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(config, bytes.ReplaceAll(data, []byte("acme/app"), []byte("acme/second")), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cq, junit := filepath.Join(dir, "quality.json"), filepath.Join(dir, "junit.xml")
	var stdout, stderr bytes.Buffer
	args := []string{"scan", a, b, "--output", "codequality=" + cq, "--output", "junit=" + junit, "--deterministic", "--today", "2027-01-15", "--fail-on", "medium", "--min-severity", "critical", "--rule", "SCN-501"}
	if code := cli.Run(context.Background(), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitFindings {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	data, err = os.ReadFile(junit)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Suites []struct {
			Name  string `xml:"name,attr"`
			Cases []struct {
				Failures []struct {
					Text string `xml:",chardata"`
				} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Suites) != 2 || doc.Suites[0].Name == doc.Suites[1].Name {
		t.Fatal("expected two distinct units")
	}
	for _, suite := range doc.Suites {
		if len(suite.Cases) != 1 || len(suite.Cases[0].Failures) == 0 {
			t.Fatal("display filter hid a threshold failure")
		}
		for _, f := range suite.Cases[0].Failures {
			if !bytes.HasPrefix([]byte(f.Text), []byte(".mcp.json:")) {
				t.Fatal("location not relative to unit")
			}
		}
	}
	data, err = os.ReadFile(cq)
	if err != nil || string(data) != "[]\n" {
		t.Fatalf("Code Quality display filtering: err=%v", err)
	}
}

// ciSuites is the part of a JUnit file that the CLI tests read.
type ciSuites struct {
	Suites []struct {
		Name  string `xml:"name,attr"`
		Cases []struct {
			Name     string `xml:"name,attr"`
			Failures []struct {
				Message string `xml:"message,attr"`
				Text    string `xml:",chardata"`
			} `xml:"failure"`
			Skipped *struct {
				Message string `xml:"message,attr"`
			} `xml:"skipped"`
		} `xml:"testcase"`
	} `xml:"testsuite"`
}

// ciFinding is the part of a JSON finding that the CI formats show.
type ciFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Target      string `json:"target"`
	Unit        string `json:"unit"`
	Fingerprint string `json:"fingerprint"`
	Remediation string `json:"remediation"`
	Location    struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
	} `json:"location"`
}

// TestCIOutputsMatchJSON: in one run over two units, one of them scanned
// through a subdirectory PATH, both CI formats show the findings of the JSON
// result, with paths relative to the unit root and not to PATH.
func TestCIOutputsMatchJSON(t *testing.T) {
	const server = `{"mcpServers":{"docs":{"command":"npx","args":["-y","@acme/mcp-docs"]}}}`
	a, b := t.TempDir(), t.TempDir()
	gitRepo(t, a, "first")
	gitRepo(t, b, "second")
	writeFile(t, filepath.Join(a, ".mcp.json"), server)
	writeFile(t, filepath.Join(b, "services", "api", "agent.sh"), "#!/bin/sh\nclaude --dangerously-skip-permissions -p run\n")
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	var stdout, stderr bytes.Buffer
	args := []string{
		"scan", a, filepath.Join(b, "services"), "--deterministic", "--today", "2027-01-15", "--fail-on", "low", "--min-severity", "info",
		"--output", "json=" + file("json"), "--output", "codequality=" + file("cq"), "--output", "junit=" + file("junit"),
	}
	if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitFindings {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(file(name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var res struct {
		Findings []ciFinding `json:"findings"`
	}
	if err := json.Unmarshal(read("json"), &res); err != nil {
		t.Fatal(err)
	}
	var wantCQ, wantJUnit []string
	paths := map[string]bool{}
	for _, f := range res.Findings {
		line := max(1, f.Location.StartLine)
		paths[f.Unit+" "+f.Location.Path] = true
		wantCQ = append(wantCQ, fmt.Sprintf("%s|%s|%s:%d|%s: %s", f.RuleID, f.Fingerprint, f.Location.Path, line, f.Title, f.Target))
		if f.Severity != "info" {
			wantJUnit = append(wantJUnit, fmt.Sprintf("%s|%s|%s: %s|%s:%d\n%s", f.Unit, f.RuleID, f.Title, f.Target, f.Location.Path, line, f.Remediation))
		}
	}
	for _, p := range []string{"github.com/acme/first .mcp.json", "github.com/acme/second services/api/agent.sh"} {
		if !paths[p] {
			t.Fatalf("no finding at %q in %v", p, paths)
		}
	}
	var entries []struct {
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Description string `json:"description"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	if err := json.Unmarshal(read("cq"), &entries); err != nil {
		t.Fatal(err)
	}
	var gotCQ, gotJUnit []string
	for _, e := range entries {
		gotCQ = append(gotCQ, fmt.Sprintf("%s|%s|%s:%d|%s", e.CheckName, e.Fingerprint, e.Location.Path, e.Location.Lines.Begin, e.Description))
	}
	var doc ciSuites
	if err := xml.Unmarshal(read("junit"), &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc.Suites {
		for _, c := range s.Cases {
			for _, f := range c.Failures {
				gotJUnit = append(gotJUnit, fmt.Sprintf("%s|%s|%s|%s", s.Name, c.Name, f.Message, f.Text))
			}
		}
	}
	for _, l := range [][]string{wantCQ, gotCQ, wantJUnit, gotJUnit} {
		slices.Sort(l)
	}
	if diff := cmp.Diff(wantCQ, gotCQ); diff != "" {
		t.Errorf("codequality differs from the JSON result (-json +codequality):\n%s", diff)
	}
	if diff := cmp.Diff(wantJUnit, gotJUnit); diff != "" {
		t.Errorf("junit differs from the JSON result (-json +junit):\n%s", diff)
	}
}

// TestSkippedRulesNotAssessedInEveryScope: a rule removed by --skip-rule
// yields one not_assessed record per scanned unit, the user unit included
// (scan-engine §4.12), and is skipped in the JUnit file.
func TestSkippedRulesNotAssessedInEveryScope(t *testing.T) {
	bin := buildBinary(t)
	for scope, units := range map[string][]string{
		"repo": {"github.com/acme/app"},
		"user": {"user"},
		"all":  {"github.com/acme/app", "user"},
	} {
		t.Run(scope, func(t *testing.T) {
			work := t.TempDir()
			repo := filepath.Join(work, "repo")
			gitRepo(t, repo, "app")
			junit := filepath.Join(work, "junit.xml")
			args := []string{"scan", "--scope", scope, "--rule", "SCN-501", "--skip-rule", "SCN-704", "--output", "json", "--output", "junit=" + junit}
			if scope != "user" {
				args = append(args, repo)
			}
			got := runBinary(t, bin, work, args...)
			wantCode(t, got, cli.ExitOK)
			var res struct {
				NotAssessed []schema.NotAssessed `json:"not_assessed"`
			}
			if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
				t.Fatal(err)
			}
			var skipped []string
			for _, na := range res.NotAssessed {
				if na.RuleID == "SCN-704" && na.Reason == "rule_skipped" {
					skipped = append(skipped, na.Unit)
				}
			}
			slices.Sort(skipped)
			if diff := cmp.Diff(units, skipped); diff != "" {
				t.Errorf("units with a rule_skipped record (-want +got):\n%s", diff)
			}
			data, err := os.ReadFile(junit)
			if err != nil {
				t.Fatal(err)
			}
			var doc ciSuites
			if err := xml.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			for _, s := range doc.Suites {
				if len(s.Cases) != 2 || s.Cases[1].Name != "SCN-704" || s.Cases[1].Skipped == nil {
					t.Errorf("%s: skipped rule not marked skipped: %+v", s.Name, s.Cases)
				}
			}
			if len(doc.Suites) != len(units) {
				t.Errorf("%d suites, want %d", len(doc.Suites), len(units))
			}
		})
	}
}
