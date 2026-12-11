// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
)

// onlyHTMLFile fails unless dir holds exactly the one HTML report name.
func onlyHTMLFile(t *testing.T, dir, name string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("%s holds %d entries, want only %s", dir, len(entries), name)
	}

	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || !strings.HasPrefix(string(data), "<!DOCTYPE html>") {
		t.Fatalf("%s is no HTML report (%v)", name, err)
	}
}

// TestReportHTML: report --format html writes one file and exits with the scan's own code (the
// fixture's run.exit_code is 1); an upload projection is refused with exit 2 and no file.
func TestReportHTML(t *testing.T) {
	in := writeReportInput(t, func(s string) string { return s })
	dir := t.TempDir()

	stdout, stderr, code := runCLI(t, "report", "--format", "html", in, "-o", filepath.Join(dir, "r.html"))
	if code != 1 || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 1 and no stdout", code, stdout, stderr)
	}

	onlyHTMLFile(t, dir, "r.html")

	upload := writeReportInput(t, func(s string) string {
		return strings.Replace(s, `"complete": true,`, `"complete": true, "projection": "upload",`, 1)
	})
	refused := filepath.Join(t.TempDir(), "r.html")

	if _, stderr, code := runCLI(t, "report", "--format", "html", upload, "-o", refused); code != 2 || !strings.Contains(stderr, "upload projection") {
		t.Errorf("upload projection: exit %d, stderr %q; want 2", code, stderr)
	}

	if _, err := os.Stat(refused); err == nil {
		t.Error("an HTML report of an upload projection was written")
	}
}

// TestReportHTMLInvalidInput covers schema rejection and invalid render-time input without output.
func TestReportHTMLInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		renderInvalid       bool
	}{
		{"missing exit code", `"exit_code": 1,`, "", false},
		{"null exit code", `"exit_code": 1`, `"exit_code": null`, false},
		{"unknown exit code", `"exit_code": 1`, `"exit_code": 4`, false},
		{"integer overflow", `"files_examined": 12`, `"files_examined": 9223372036854775808`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := writeReportInput(t, func(s string) string {
				if !strings.Contains(s, tc.before) {
					t.Fatal("fixture does not contain the member to replace")
				}
				return strings.Replace(s, tc.before, tc.after, 1)
			})
			if tc.renderInvalid {
				raw, err := os.ReadFile(in)
				if err != nil {
					t.Fatal(err)
				}
				res, err := report.ReadResult(raw)
				if err != nil {
					t.Fatalf("input must pass schema validation: %v", err)
				}
				if _, err := report.RenderHTML(res); !errors.Is(err, report.ErrInvalid) {
					t.Fatalf("RenderHTML error = %v, want ErrInvalid", err)
				}
			}
			for _, file := range []bool{false, true} {
				out := filepath.Join(t.TempDir(), "r.html")
				args := []string{"report", "--format", "html", in}
				if file {
					args = append(args, "-o", out)
				}
				stdout, stderr, code := runCLI(t, args...)
				if code != 2 || stdout != "" || stderr == "" {
					t.Errorf("file=%v: exit %d, stdout %q, stderr %q; want 2, no stdout and a diagnostic", file, code, stdout, stderr)
				}
				if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("file=%v: refused report exists or cannot be checked: %v", file, err)
				}
			}
		})
	}
}

// TestReportHTMLWriteFailure keeps an output failure distinct from a refused input.
func TestReportHTMLWriteFailure(t *testing.T) {
	in := writeReportInput(t, func(s string) string { return s })
	out := filepath.Join(t.TempDir(), "missing", "r.html")
	stdout, stderr, code := runCLI(t, "report", "--format", "html", in, "-o", out)
	if code != 3 || stdout != "" || stderr == "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 3, no stdout and a diagnostic", code, stdout, stderr)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed report exists or cannot be checked: %v", err)
	}
}

// TestScanOutputHTML: scan --scope all --output html=FILE writes one file and exits with the scan's
// own code (the skeleton has a finding at the default --fail-on high).
func TestScanOutputHTML(t *testing.T) {
	bin := buildBinary(t)
	tr := makeFlagTrees(t)
	dir := t.TempDir()

	got := runBinary(t, bin, tr.work, "scan", "--scope", "all", tr.skeleton, "--output", "html="+filepath.Join(dir, "r.html"))
	wantCode(t, got, 1)

	if got.stdout != "" {
		t.Errorf("stdout = %q, want nothing", got.stdout)
	}

	onlyHTMLFile(t, dir, "r.html")
}
