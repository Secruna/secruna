// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestGeneratedHooks(t *testing.T) {
	got, err := generatedHooks()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../../integrations/claude-plugin-guard/hooks/hooks.json")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Fatalf("regenerate with tools/go run ./tools/gen/pluginguard (-want +got):\n%s", diff)
	}
}

func TestManifestVersion(t *testing.T) {
	b, err := os.ReadFile("../../../integrations/claude-plugin-guard/.claude-plugin/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct{ Name, Version string }
	if err := json.Unmarshal(b, &manifest); err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "../../../cmd/secruna/main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	version := ""
	ast.Inspect(f, func(n ast.Node) bool {
		v, ok := n.(*ast.ValueSpec)
		if ok && len(v.Names) == 1 && v.Names[0].Name == "version" && len(v.Values) == 1 {
			if lit, ok := v.Values[0].(*ast.BasicLit); ok {
				version, _ = strconv.Unquote(lit.Value)
			}
		}
		return true
	})
	if version == "" || manifest.Name != "secruna-guard" || manifest.Version != version {
		t.Fatalf("manifest identity = %q %q, want secruna-guard %q", manifest.Name, manifest.Version, version)
	}
}
