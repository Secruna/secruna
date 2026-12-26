// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

const reportFixture = "../scan/report/testdata/multi-client-result.json"

// writeUserResult writes a minimal --scope user result for host to dir and
// returns its path.
func writeUserResult(t *testing.T, dir, host string) string {
	t.Helper()

	path := filepath.Join(dir, host+".json")
	if err := os.WriteFile(path, userResultJSON(t, host), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// writeReportInput copies the fixture into a temporary directory, with edit applied to its text.
func writeReportInput(t *testing.T, edit func(string) string) string {
	t.Helper()

	raw, err := os.ReadFile(reportFixture)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(path, []byte(edit(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// userResultJSON renders a minimal --scope user result for host.
func userResultJSON(t *testing.T, host string) []byte {
	t.Helper()

	res, err := report.Assemble(report.Input{
		Tool:  report.Tool{Version: "0.1.0", RulesVersion: "2026.11", Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run:   report.Run{Scope: "user", Mode: "local", Complete: true, FailOn: "high", Host: host},
		Units: []report.Unit{{ID: "user", Kind: "user"}},
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	data, err := report.RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	return data
}

// TestReportMerge: report merge writes one valid result with a unit per
// device and exits 0; a result of another major schema version is refused
// with exit 2 and no output file; report --format md renders the merged
// result with its per-unit table.
func TestReportMerge(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a, b := writeUserResult(t, dir, "alice-laptop"), writeUserResult(t, dir, "bob-laptop")
	merged := filepath.Join(dir, "merged.json")

	var out, errs bytes.Buffer
	if code := cli.Run(t.Context(), []string{"report", "merge", a, b, "-o", merged}, &out, &errs, cli.Build{}); code != 0 {
		t.Fatalf("report merge: exit %d, stderr %q", code, errs.String())
	}

	data, err := os.ReadFile(merged)
	if err != nil {
		t.Fatal(err)
	}

	if err := schema.Validate(schema.ScanV1, data); err != nil {
		t.Fatalf("merged result does not validate: %v", err)
	}

	var doc struct {
		Units []struct{ ID string }
	}
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Units) != 2 || doc.Units[0].ID != "user:alice-laptop" || doc.Units[1].ID != "user:bob-laptop" {
		t.Errorf("merged units %+v (%v)", doc.Units, err)
	}

	v2 := filepath.Join(dir, "v2.json")
	if err := os.WriteFile(v2, bytes.Replace(userResultJSON(t, "bob-laptop"), []byte(`"secruna.scan/v1"`), []byte(`"secruna.scan/v2"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}

	refused := filepath.Join(dir, "refused.json")
	out.Reset()
	errs.Reset()

	if code := cli.Run(t.Context(), []string{"report", "merge", a, v2, "-o", refused}, &out, &errs, cli.Build{}); code != 2 {
		t.Errorf("merge of v1 and v2: exit %d, want 2", code)
	}

	if _, err := os.Stat(refused); !os.IsNotExist(err) {
		t.Errorf("a refused merge wrote its output file (%v)", err)
	}

	if strings.Contains(errs.String(), dir) {
		t.Errorf("stderr names the input path: %q", errs.String())
	}

	out.Reset()
	errs.Reset()

	if code := cli.Run(t.Context(), []string{"report", "--format", "md", merged}, &out, &errs, cli.Build{}); code != 0 {
		t.Fatalf("report --format md: exit %d, stderr %q", code, errs.String())
	}

	if !strings.Contains(out.String(), "## Per-repository table") || !strings.Contains(out.String(), "| user:bob-laptop |") {
		t.Errorf("Markdown lacks the per-unit table:\n%s", out.String())
	}

	for _, args := range [][]string{
		{"report", "merge"},
		{"report", "--format", "docx", merged},
		{"report", "--format", "md"},
		{"report", "--format", "md", filepath.Join(dir, "absent.json")},
	} {
		if code := cli.Run(t.Context(), args, &out, &errs, cli.Build{}); code != 2 {
			t.Errorf("%q: exit %d, want 2", args[1:], code)
		}
	}
}

// failingWriter refuses every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestReportWriteFailure: an output that cannot be written is exit 3, to a
// file and to standard output, for the merge and the Markdown and HTML
// reports; the message does not name the path.
func TestReportWriteFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	in := writeUserResult(t, dir, "alice-laptop")

	for name, args := range map[string][]string{
		"merge": {"report", "merge", in},
		"md":    {"report", "--format", "md", in},
		"html":  {"report", "--format", "html", in},
	} {
		var out, errs bytes.Buffer

		toFile := append(slices.Clone(args), "-o", filepath.Join(dir, "absent", "out"))

		code := cli.Run(t.Context(), toFile, &out, &errs, cli.Build{})
		if code != cli.ExitInternal || out.Len() != 0 || !strings.Contains(errs.String(), "write the report") || strings.Contains(errs.String(), dir) {
			t.Errorf("%s to a file: exit %d, stdout %q, stderr %q; want 3 and a message without the path", name, code, out.String(), errs.String())
		}

		errs.Reset()

		code = cli.Run(t.Context(), args, failingWriter{}, &errs, cli.Build{})
		if code != cli.ExitInternal || !strings.Contains(errs.String(), "write the report") {
			t.Errorf("%s to standard output: exit %d, stderr %q; want 3", name, code, errs.String())
		}
	}
}

// TestReadMergeInputsLimits: the inputs of one merge are read up to a total
// size, and more inputs than a merge takes are refused before any is read.
func TestReadMergeInputsLimits(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	absent := filepath.Join(dir, "absent")

	var paths []string

	for _, name := range []string{"a", "b"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("12345"), 0o600); err != nil {
			t.Fatal(err)
		}

		paths = append(paths, p)
	}

	got, err := cli.ReadMergeInputs(paths, 10)
	if err != nil || len(got) != 2 || string(got[1]) != "12345" {
		t.Errorf("at the limit: %q, %v; want both inputs", got, err)
	}

	if got, err := cli.ReadMergeInputs(paths, 9); got != nil || err == nil || !strings.Contains(err.Error(), "together") {
		t.Errorf("past the limit: %q, %v; want a refusal of the total size", got, err)
	}

	// An input that cannot be read keeps its own message.
	if _, err := cli.ReadMergeInputs([]string{absent}, 10); err == nil || strings.Contains(err.Error(), "together") {
		t.Errorf("absent input: %v, want the refusal of an unreadable result", err)
	}

	args := []string{"report", "merge"}
	for range report.MaxMergeInputs + 1 {
		args = append(args, absent)
	}

	if _, stderr, code := runCLI(t, args...); code != cli.ExitUsage || !strings.Contains(stderr, "at most 10000") {
		t.Errorf("%d inputs: exit %d, stderr %q; want 2 naming the limit", len(args)-2, code, stderr)
	}
}

// TestReportPDFRefusals: without typst on PATH the command exits 2 with installation
// instructions; an upload projection, an unknown format and a missing input exit 2 as well, and
// no PDF is written.
func TestReportPDFRefusals(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no typst

	same := func(s string) string { return s }
	upload := func(s string) string {
		return strings.Replace(s, `"complete": true,`, `"complete": true, "projection": "upload",`, 1)
	}

	cases := []struct {
		name, want string
		edit       func(string) string
		args       []string
	}{
		{"no typst", "Typst is not available: typst was not found on PATH. Install Typst", same, nil},
		{"upload projection", "upload projection", upload, nil},
		{"unknown format", "", same, []string{"--format", "docx"}},
		{"no format", "", same, []string{"--format", ""}},
	}
	for _, tc := range cases {
		in := writeReportInput(t, tc.edit)
		out := filepath.Join(filepath.Dir(in), "r.pdf")
		args := append([]string{"report", "--format", "pdf", in, "-o", out}, tc.args...)

		stdout, stderr, code := runCLI(t, args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 and %q", tc.name, code, stdout, stderr, tc.want)
		}

		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a PDF was written", tc.name)
		}
	}

	// A policy file that is absent or too large is refused with a fixed text that names no path.
	in := writeReportInput(t, same)
	large := filepath.Join(filepath.Dir(in), "large.yaml")
	if err := os.WriteFile(large, make([]byte, 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, policy := range []string{large, filepath.Join(filepath.Dir(in), "absent.yaml")} {
		_, stderr, code := runCLI(t, "report", "--format", "pdf", in, "--policy", policy)
		if want := "secruna report: the policy file cannot be read or is larger than 1 MiB\n"; code != 2 || stderr != want {
			t.Errorf("policy %s: exit %d, stderr %q; want 2 and %q", filepath.Base(policy), code, stderr, want)
		}
	}

	if _, _, code := runCLI(t, "report", "--format", "pdf", filepath.Join(t.TempDir(), "absent.json")); code != 2 {
		t.Errorf("absent input: exit %d, want 2", code)
	}
}

// TestReportPDFOnlyFlags: a flag of the PDF report is refused with another format instead of being
// ignored, and nothing is written.
func TestReportPDFOnlyFlags(t *testing.T) {
	t.Parallel()

	in := writeReportInput(t, func(s string) string { return s })
	out := filepath.Join(filepath.Dir(in), "report")

	for _, format := range []string{"md", "html"} {
		for _, flag := range []string{"--title", "--client-name", "--assessor", "--policy"} {
			_, stderr, code := runCLI(t, "report", "--format", format, in, "-o", out, flag, "")
			if code != cli.ExitUsage || !strings.Contains(stderr, "take effect only with --format pdf") {
				t.Errorf("--format %s %s: exit %d, stderr %q; want 2 and the reason", format, flag, code, stderr)
			}

			if _, err := os.Stat(out); err == nil {
				t.Errorf("--format %s %s: a report was written", format, flag)
			}
		}
	}
}
