// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func statusTestProblems(doc string) []string {
	root, err := os.OpenRoot("../..")
	if err != nil {
		return []string{err.Error()}
	}
	defer func() { _ = root.Close() }()
	section := strings.SplitN(doc, "### 7.1", 2)
	if len(section) != 2 {
		return []string{"missing core mapping"}
	}
	table := strings.SplitN(section[1], "### 7.2", 2)[0]
	tokens := regexp.MustCompile("`([^`]+)`")
	var rows, problems []string
	for _, line := range strings.Split(table, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 6 || strings.TrimSpace(cells[1]) == "#" || strings.Contains(cells[1], "---") {
			continue
		}
		row := strings.TrimSpace(cells[1])
		rows = append(rows, row)
		location := map[string]string{"10": "testdata/conformance/fingerprint/", "11": "testdata/conformance/mcpid/", "16": "internal/cli/scan_test.go"}[row]
		atLocation := location == ""
		var dir string
		declared := map[string]bool{}
		for _, match := range tokens.FindAllStringSubmatch(cells[3]+cells[4], -1) {
			path := match[1]
			if !strings.HasSuffix(path, "_test.go") && !strings.HasSuffix(path, "_test.py") {
				continue
			}
			if strings.Contains(path, "/") {
				dir = filepath.Dir(path)
			} else {
				path = filepath.Join(dir, path)
			}
			data, err := root.ReadFile(path)
			if err != nil {
				problems = append(problems, fmt.Sprintf("row %s: missing file %s", row, path))
				continue
			}
			atLocation = atLocation || strings.HasPrefix(path, location)
			if strings.HasSuffix(path, ".py") {
				for _, name := range regexp.MustCompile(`(?m)^    def (test_\w+)\(self\):`).FindAllStringSubmatch(string(data), -1) {
					declared[name[1]] = true
				}
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, data, 0)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
					declared[fn.Name.Name] = true
				}
			}
		}
		for _, match := range tokens.FindAllStringSubmatch(cells[4], -1) {
			name := match[1]
			if regexp.MustCompile(`^(Test|Fuzz|test_)\w+$`).MatchString(name) && !declared[name] {
				problems = append(problems, fmt.Sprintf("row %s: missing declaration %s", row, name))
			}
		}
		if !atLocation {
			problems = append(problems, "row "+row+": missing stated location")
		}
	}
	if want := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "15", "16"}; !slices.Equal(rows, want) {
		problems = append(problems, "missing, duplicated or reordered core row")
	}
	return problems
}

func TestScanCoreStatusTests(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/conformance/scan-core-mapping.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if problems := statusTestProblems(doc); len(problems) != 0 {
		t.Errorf("mapping: %v", problems)
	}
	for _, broken := range []string{
		strings.ReplaceAll(doc, "TestFingerprintStabilityMatrix", "TestAbsentCheckpoint"),
		strings.ReplaceAll(doc, "fingerprint_prop_test.go", "missing_test.go"),
		strings.ReplaceAll(doc, "| 16 |", "| 99 |"),
	} {
		if len(statusTestProblems(broken)) == 0 {
			t.Error("broken mapping accepted")
		}
	}
}
