// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// TestQuoteMarkerMustPrecedeTheText: a quote marker covers only what follows
// it. Text before the marker on its line is not quoted.
func TestQuoteMarkerMustPrecedeTheText(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		"It is a sandbox. <!-- claims:quote -->",
		"It is a sandbox. <!-- claims:quote --> Not a sandbox.",
		"const m = \"a sandbox\" // claims:quote",
	} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()

			readme := base()["README.md"] + "\n" + line + "\n"
			expect(t, with(base(), "README.md", readme), kit.ExitViolation, "CLAIM005 README.md:5: forbidden phrase \"sandbox\"")
		})
	}

	// A phrase that starts before the marker is not completed by quoted text.
	split := base()["README.md"] + "\nIt can <!-- claims:quote --> never leak.\n"
	expect(t, with(base(), "README.md", split), kit.ExitClean, "quoted prohibitions: 1")

	// The same text after the marker is quoted.
	readme := base()["README.md"] + "\n<!-- claims:quote --> Not a sandbox.\n"
	expect(t, with(base(), "README.md", readme), kit.ExitClean, "quoted prohibitions: 1")
}

// TestBackingTestMustRun: a test: backing counts only when its declaration is
// compiled into a required-tests run on the CI platform (linux/amd64, without
// build tags or with the tag "integration") and never skips. A declaration in a
// block comment, in a file excluded by a build constraint or a file-name
// suffix, or a test that calls t.Skip does not back a claim.
func TestBackingTestMustRun(t *testing.T) {
	t.Parallel()

	const head = "package a\n\nimport \"testing\"\n\n"

	for name, file := range map[string]struct{ path, content string }{
		"block comment":  {"pkg/a/a_test.go", head + "/*\nfunc TestNoHost(t *testing.T) {}\n*/\n"},
		"string literal": {"pkg/a/a_test.go", head + "var s = `\nfunc TestNoHost(t *testing.T) {}\n`\n"},
		"ignore tag":     {"pkg/a/a_test.go", "//go:build ignore\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"sabotage tag":   {"pkg/a/a_test.go", "//go:build sabotage_x\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"other suite":    {"pkg/a/a_test.go", "//go:build e2e\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"two suites":     {"pkg/a/a_test.go", "//go:build integration && e2e\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"suite other OS": {"pkg/a/a_test.go", "//go:build integration && windows\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"suite skip":     {"pkg/a/a_test.go", "//go:build integration\n\n" + head + "func TestNoHost(t *testing.T) { t.Skip(\"later\") }\n"},
		"other OS tag":   {"pkg/a/a_test.go", "//go:build windows\n\n" + head + "func TestNoHost(t *testing.T) {}\n"},
		"OS file name":   {"pkg/a/a_windows_test.go", head + "func TestNoHost(t *testing.T) {}\n"},
		"method":         {"pkg/a/a_test.go", head + "type s struct{}\n\nfunc (s) TestNoHost(t *testing.T) {}\n"},
		"skip":           {"pkg/a/a_test.go", head + "func TestNoHost(t *testing.T) { t.Skip(\"later\") }\n"},
		"skipf nested":   {"pkg/a/a_test.go", head + "func TestNoHost(t *testing.T) {\n\tif true {\n\t\tt.Skipf(\"%d\", 1)\n\t}\n}\n"},
		"skip now":       {"pkg/a/a_test.go", head + "func TestNoHost(t *testing.T) { t.SkipNow() }\n"},
		"not Go":         {"pkg/a/a_test.go", "func TestNoHost(t *testing.T) {}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := base()
			delete(files, "pkg/a/a_test.go")
			files[file.path] = file.content

			expect(t, files, kit.ExitViolation,
				"CLAIM003 docs/claims.md:7: CLM-acme-no-host backing does not exist: test:pkg/a#TestNoHost")
		})
	}

	// A constraint that holds on linux/amd64 without tags or with the tag
	// "integration" still counts.
	for name, content := range map[string]string{
		"linux tag":   "//go:build linux || darwin\n\n" + head + "func TestNoHost(t *testing.T) {}\n",
		"negated tag": "//go:build !sabotage_x\n\n" + head + "func TestNoHost(t *testing.T) {}\n",
		"suite tag":   "//go:build integration\n\n" + head + "func TestNoHost(t *testing.T) {}\n",
		"not suite":   "//go:build !integration\n\n" + head + "func TestNoHost(t *testing.T) {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			expect(t, with(base(), "pkg/a/a_test.go", content), kit.ExitClean, "0 findings")
		})
	}
}

// TestSymlinksDoNotLeaveTheRoot: a scanned file, a backing directory or a
// backing file that is a symbolic link out of the repository is not followed.
// A scanned path the check cannot read stops it (exit 2); a
// backing it cannot read does not exist (CLAIM003).
func TestSymlinksDoNotLeaveTheRoot(t *testing.T) {
	t.Parallel()

	outside := tree(t, map[string]string{
		"README.md":         "Secruna.\n",
		"pkg/a/a_test.go":   base()["pkg/a/a_test.go"],
		"limits.md":         "# Limits\n",
		"workflows/ci.yml":  "name: ci\njobs:\n  claims:\n    name: claims\n",
		"workflows/ci2.yml": "name: ci\n",
	})

	link := func(t *testing.T, root, name, target string) {
		t.Helper()

		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}

	runAt := func(t *testing.T, root string, list lister) (int, string) {
		t.Helper()

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-root", root}, &stdout, &stderr, list)

		return code, stdout.String() + stderr.String()
	}

	// only lists the files of base(), so that a link is reached only as a backing.
	only := func(context.Context, string) ([]string, error) { return []string{"README.md", "docs/claims.md"}, nil }

	t.Run("scanned file", func(t *testing.T) {
		t.Parallel()

		root := tree(t, base())
		link(t, root, "docs/guide.md", filepath.Join(outside, "README.md"))

		if code, out := runAt(t, root, walk); code != kit.ExitCannotRun || !strings.Contains(out, "claims: cannot read docs/guide.md") {
			t.Fatalf("exit %d, want 2\n%s", code, out)
		}
	})

	t.Run("backing directory", func(t *testing.T) {
		t.Parallel()

		files := base()
		delete(files, "pkg/a/a_test.go")
		root := tree(t, files)
		link(t, root, "pkg/a", filepath.Join(outside, "pkg", "a"))

		if code, out := runAt(t, root, only); code != kit.ExitViolation || !strings.Contains(out, "CLAIM003 docs/claims.md:7:") {
			t.Fatalf("exit %d, want 1 with CLAIM003\n%s", code, out)
		}
	})

	t.Run("backing document", func(t *testing.T) {
		t.Parallel()

		row := strings.Replace(strings.Replace(goodRow, "test:pkg/a#TestNoHost", "doc:docs/limits.md#limits", 1), "| test |", "| doc |", 1)
		root := tree(t, with(base(), "docs/claims.md", registerHead+row))
		link(t, root, "docs/limits.md", filepath.Join(outside, "limits.md"))

		if code, out := runAt(t, root, only); code != kit.ExitViolation || !strings.Contains(out, "CLAIM003 docs/claims.md:7:") {
			t.Fatalf("exit %d, want 1 with CLAIM003\n%s", code, out)
		}
	})

	t.Run("backing workflows", func(t *testing.T) {
		t.Parallel()

		row := strings.Replace(strings.Replace(goodRow, "test:pkg/a#TestNoHost", "job:ci / claims", 1), "| test |", "| job |", 1)
		root := tree(t, with(base(), "docs/claims.md", registerHead+row))
		link(t, root, ".github/workflows", filepath.Join(outside, "workflows"))

		if code, out := runAt(t, root, only); code != kit.ExitViolation || !strings.Contains(out, "CLAIM003 docs/claims.md:7:") {
			t.Fatalf("exit %d, want 1 with CLAIM003\n%s", code, out)
		}
	})

	// A link that stays inside the root is read.
	t.Run("inside", func(t *testing.T) {
		t.Parallel()

		root := tree(t, base())
		link(t, root, "docs/guide.md", "../README.md")

		if code, out := runAt(t, root, walk); code != kit.ExitViolation || !strings.Contains(out, "CLAIM002 docs/guide.md:3:") {
			t.Fatalf("exit %d, want 1 with the marker read through the link\n%s", code, out)
		}
	})
}
