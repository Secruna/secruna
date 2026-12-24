// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/schema"
)

// outputRunner answers each program, named by its file name, with its own
// output; a program it does not hold fails.
type outputRunner map[string]string

func (r outputRunner) Run(_ context.Context, path string, _, _ []string) ([]byte, error) {
	out, ok := r[strings.TrimSuffix(filepath.Base(path), ".exe")]
	if !ok {
		return nil, errors.New("exit status 1")
	}

	return []byte(out), nil
}

// outputDetector finds the given programs in one directory of PATH, which
// it returns resolved, and answers them with r.
func outputDetector(t *testing.T, r outputRunner, programs ...string) (*versions.Detector, string) {
	t.Helper()

	bin, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range programs {
		if err := os.WriteFile(filepath.Join(bin, clientFile(p)), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	return versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: r,
	}), bin
}

// unknownVersions are the client_version_unknown diagnostics of res.
func unknownVersions(res Result) []schema.Diagnostic {
	var out []schema.Diagnostic

	for _, d := range res.Diagnostics {
		if d.Code == versions.DiagUnknown {
			out = append(out, d)
		}
	}

	return out
}

// TestCursorProgramsShareOneClient: cursor and cursor-agent fill the one
// cursor client. The editor's version wins when both answer; the version of
// cursor-agent is used only when the editor gives none, and then a
// diagnostic names the editor's failure.
func TestCursorProgramsShareOneClient(t *testing.T) {
	t.Parallel()

	const editor, agent = "1.7.28\n", "2025.09.18-7ae6800\n"

	for _, tc := range []struct {
		name   string
		runner outputRunner
		want   string
		failed []string
	}{
		{"both", outputRunner{"cursor": editor, "cursor-agent": agent}, "1.7.28", nil},
		{"editor only", outputRunner{"cursor": editor}, "1.7.28", []string{"cursor-agent"}},
		{"agent only", outputRunner{"cursor-agent": agent}, "2025.09.18-7ae6800", []string{"cursor"}},
		{"neither", outputRunner{}, "", []string{"cursor", "cursor-agent"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			repo := workTree(t)
			if err := os.MkdirAll(filepath.Join(repo, ".cursor"), 0o700); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(repo, ".cursor", "mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}

			det, _ := outputDetector(t, tc.runner, "cursor", "cursor-agent")

			res, err := Scan(t.Context(), Options{Paths: []string{repo}, DetectVersions: true, Detector: det})
			if err != nil {
				t.Fatal(err)
			}

			var got []string
			for _, n := range res.Nodes {
				if n.Kind == parse.KindClient && n.Client == "cursor" {
					v, _ := n.Root().Get("version")
					s, _ := v.Str()
					got = append(got, s)
				}
			}

			if !slices.Equal(got, []string{tc.want}) {
				t.Errorf("cursor client versions = %q, want %q", got, tc.want)
			}

			var failed []string
			for _, d := range unknownVersions(res) {
				failed = append(failed, strings.Fields(d.Message)[0])
			}

			if !slices.Equal(failed, tc.failed) {
				t.Errorf("programs without a version = %q, want %q", failed, tc.failed)
			}
		})
	}
}

// TestDetectVersionsNamesFailedRun: a program that was run and gave no
// version is a warning with its path in quotes and the reason, reported
// once for units that share the detector and without the program's output.
func TestDetectVersionsNamesFailedRun(t *testing.T) {
	t.Parallel()

	det, bin := outputDetector(t, outputRunner{"codex": "text of the program"}, "codex")
	opts := Options{Paths: []string{workTree(t)}, DetectVersions: true, Detector: det}

	var got []schema.Diagnostic

	for range 2 {
		res, err := Scan(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}

		got = append(got, unknownVersions(res)...)
	}

	want := []schema.Diagnostic{{
		Code: "client_version_unknown", Class: "warning",
		Message: `codex at "` + filepath.Join(bin, clientFile("codex")) + `" gave no version: its output is not a version`,
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}
