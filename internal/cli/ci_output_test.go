// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/cli"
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
