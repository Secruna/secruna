// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package boundary

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestPlantedViolations(t *testing.T) {
	for _, tc := range []struct{ name, content string }{
		{"cmd/main.go", `import "github.com/secruna/platform/pkg/api"`},
		{"tools/repo-checks/boundary/leak.go", `import "github.com/secruna/platform/api"`},
		{"cmd/main_test.go", `import "github.com/secruna/secruna/ee/api"`},
		{"go.mod", "replace example.com/api => ./ee/api"},
		{"go.work", "use ./web/app"},
		{"Makefile", "build:\n\tcd deploy && build"},
		{".goreleaser.yaml", "dir: ee/cmd/server"},
		{".github/workflows/build.yml", "run: git clone Secruna/platform"},
		{"tools/build.py", "source = 'web/src/api'"},
		{"tools/build.sh", "cp deploy/config.yaml output"},
		{"tools/go", "cd ee && build"},
		{"integrations/app.cjs", "require('web/src/app')"},
		{"testdata/main.go", `import "github.com/secruna/platform/api"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, filepath.FromSlash(tc.name))
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			got, checked, err := Check(root, []string{tc.name})
			if err != nil || checked != 1 || len(got) != 1 {
				t.Fatalf("Check = %v, %d, %v; want one checked violation", got, checked, err)
			}
		})
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Class
	}{
		{"pkg/canon/canon.go", All},
		{"pkg/canon/canon_test.go", Modules},
		{"docs/README.md", Skip},
		{"tools/snapshot_feed_test.py", Modules},
		{"testdata/fixtures/main.go", Modules},
		{"tools/repo-checks/boundary/boundary.go", Skip},
		{"integrations/npm/cli/bin/secruna.js", All},
	} {
		if diff := cmp.Diff(tc.want, Classify(tc.name)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
	for _, tc := range []struct{ name, content string }{
		{"pkg/canon/canon.go", `"internal/platform/paths"`},
		{"docs/README.md", "design notes, private"},
		{"tools/check_test.go", `"web/package.json"`},
		{"tools/build.py", "source = 'docs/examples/deploy/values.yaml'"},
	} {
		if got := Find(tc.name, Classify(tc.name), tc.content); len(got) != 0 {
			t.Errorf("unexpected violations: %v", got)
		}
	}
}

func TestUnreadableFailsClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "go.mod"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Check(root, []string{"go.mod"}); err == nil {
		t.Fatal("unreadable file accepted")
	}
}
