// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCITrustAndPins(t *testing.T) {
	for _, trust := range []string{CITrusted, CIUntrustedContributor, CIFork, "", "unexpected"} {
		got, _ := CITrigger("event", trust, Loc{Line: 3}).Get("trust")
		if trust == "" || trust == "unexpected" {
			if !got.IsUnknown() {
				t.Fatal("unknown trust became known")
			}
		} else if s, _ := got.Str(); s != trust {
			t.Errorf("trust = %q, want %q", s, trust)
		}
	}
	for _, pin := range []string{CIPinDigest, CIPinCommit, CIPinExactVersion, CIPinRange, CIPinNone, ""} {
		ref := CIReference("action", NewString("acme/action@v1", "", Loc{Line: 4}), pin)
		got, _ := ref.Get("pin")
		if pin == "" {
			if !got.IsUnknown() {
				t.Fatal("unknown pin became known")
			}
		} else if s, _ := got.Str(); s != pin {
			t.Errorf("pin = %q, want %q", s, pin)
		}
		resolved, _ := ref.Get("resolved")
		if b, ok := resolved.Bool(); !ok || b {
			t.Fatal("external reference was resolved")
		}
	}
}

func TestCIModelR12(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("model files: %v", err)
	}
	for _, file := range files {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(path, "/internal/scan/") {
				t.Errorf("R12: %s imports %s", file, path)
			}
		}
	}
}
