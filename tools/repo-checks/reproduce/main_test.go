// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

// writeDist writes the GoReleaser layout of dist() into a directory.
func writeDist(t *testing.T, override map[string]string) string {
	t.Helper()

	root := t.TempDir()

	for name, file := range dist() {
		data := string(file.Data)
		if replacement, ok := override[name]; ok {
			data = replacement
		}

		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	code := reproduce.Main(t.Context(), args, &stdout, &stderr)

	return code, stdout.String(), stderr.String()
}

// Two equal builds compare as "5/5 identical"; a build that embeds the host name fails, naming the target.
func TestMainSumsAndCompare(t *testing.T) {
	t.Parallel()

	first := writeDist(t, nil)
	sums := filepath.Join(t.TempDir(), "checksums-unsigned.txt")

	code, stdout, stderr := run(t, "sums", "-dist", first, "-out", sums)
	if code != kit.ExitClean {
		t.Fatalf("sums = %d (%s), want 0", code, stderr)
	}

	if !strings.Contains(stdout, sums) {
		t.Errorf("sums stdout = %q, want the written file named", stdout)
	}

	code, stdout, _ = run(t, "compare", "-want", sums, "-dist", writeDist(t, nil))
	if code != kit.ExitClean || strings.TrimSpace(stdout) != "5/5 identical" {
		t.Errorf("compare(equal) = %d, %q; want 0, \"5/5 identical\"", code, stdout)
	}

	sabotaged := writeDist(t, map[string]string{"secruna_linux_arm64_v8.0/secruna": "linux-arm64 host-a.example.com"})

	code, stdout, _ = run(t, "compare", "-want", sums, "-dist", sabotaged)
	if code != kit.ExitViolation || !strings.Contains(stdout, "DIFFERENT linux/arm64") || !strings.Contains(stdout, "4/5 identical") {
		t.Errorf("compare(sabotaged) = %d, %q; want 1, naming linux/arm64, 4/5 identical", code, stdout)
	}

	if strings.Contains(stdout, "linux/amd64") {
		t.Errorf("compare(sabotaged) = %q names a target that is identical", stdout)
	}
}

// Missing arguments, a missing or malformed list and an incomplete build
// cannot run: exit 2, never 0.
func TestMainFailsClosed(t *testing.T) {
	t.Parallel()

	good := filepath.Join(t.TempDir(), "good.txt")
	if code, _, stderr := run(t, "sums", "-dist", writeDist(t, nil), "-out", good); code != kit.ExitClean {
		t.Fatalf("sums = %d (%s)", code, stderr)
	}

	bad := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(bad, []byte("not a list\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	incomplete := writeDist(t, nil)
	if err := os.RemoveAll(filepath.Join(incomplete, "secruna_darwin_amd64_v1")); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"no subcommand":        nil,
		"unknown subcommand":   {"verify"},
		"sums without -dist":   {"sums"},
		"sums of a partial":    {"sums", "-dist", incomplete},
		"compare without want": {"compare", "-dist", writeDist(t, nil)},
		"compare without got":  {"compare", "-want", good},
		"compare missing file": {"compare", "-want", filepath.Join(t.TempDir(), "absent.txt"), "-dist", writeDist(t, nil)},
		"compare bad list":     {"compare", "-want", bad, "-dist", writeDist(t, nil)},
		"compare partial dist": {"compare", "-want", good, "-dist", incomplete},
		"workflow absent":      {"workflow", "-file", filepath.Join(t.TempDir(), "release.yml")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if code, stdout, _ := run(t, args...); code != kit.ExitCannotRun {
				t.Errorf("Main(%q) = %d (%q), want %d", args, code, stdout, kit.ExitCannotRun)
			}
		})
	}
}

func TestMainWorkflow(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yml"), filepath.Join(dir, "bad.yml")

	if err := os.WriteFile(good, []byte(goodWorkflow), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(bad, []byte(strings.Replace(goodWorkflow, "needs: [tag, rebuild]", "needs: [tag]", 1)), 0o644); err != nil {
		t.Fatal(err)
	}

	if code, stdout, stderr := run(t, "workflow", "-file", good); code != kit.ExitClean {
		t.Errorf("workflow(good) = %d (%q, %q), want 0", code, stdout, stderr)
	}

	const want = "job release: signs or publishes without needing the job rebuild"
	if code, stdout, _ := run(t, "workflow", "-file", bad); code != kit.ExitViolation || !strings.Contains(stdout, want) {
		t.Errorf("workflow(bad) = %d (%q), want 1 and %q", code, stdout, want)
	}
}
