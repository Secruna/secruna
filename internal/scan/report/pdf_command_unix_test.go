// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package report_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

type pdfRender func(schema.Result, string, report.PDFOptions) error

// pdfCommand exercises the built command without importing its network clients.
// Build once per test, before the test varies HOME, PATH or TMPDIR between renders.
func pdfCommand(t *testing.T) pdfRender {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-ldflags", "-X main.version=0.1.0",
		"-o", bin, "github.com/secruna/secruna/cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build secruna: %v\n%s", err, out)
	}
	return func(res schema.Result, out string, opts report.PDFOptions) error {
		dir := t.TempDir()
		input := filepath.Join(dir, "scan.json")
		data, err := json.Marshal(res)
		if err != nil {
			return fmt.Errorf("encode scan: %w", err)
		}
		if err := os.WriteFile(input, data, 0o600); err != nil {
			return fmt.Errorf("write scan: %w", err)
		}
		args := []string{
			"report", "--format", "pdf", input, "-o", out,
			"--title", opts.Title, "--client-name", opts.ClientName, "--assessor", opts.Assessor,
		}
		if len(opts.Policy) != 0 {
			policy := filepath.Join(dir, "policy.yaml")
			if err := os.WriteFile(policy, opts.Policy, 0o600); err != nil {
				return fmt.Errorf("write policy: %w", err)
			}
			args = append(args, "--policy", policy)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		if err := exec.CommandContext(ctx, bin, args...).Run(); err != nil {
			return fmt.Errorf("report command: %w", err)
		}
		return nil
	}
}

// TestPDFCommand checks the integration helper against a recording compiler even
// when the real Typst is unavailable. The CLI must pass the expected report data.
func TestPDFCommand(t *testing.T) {
	render := pdfCommand(t)
	dir := t.TempDir()
	script := `#!/bin/sh
case "$1" in
--version) echo 'typst 0.15.1';;
fonts) echo 'Libertinus Serif';;
compile)
  cp "$3/data.json" "$HOME/data.json"
  for out; do :; done
  printf '%%PDF-stub' > "$out"
  ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "typst"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	t.Setenv("HOME", dir)
	res, opts := readPDFResult(t), pdfOptions()
	for _, policy := range [][]byte{nil, []byte("version: 1\nname: own-policy\nmode: observe\n")} {
		opts.Policy = policy
		out := filepath.Join(t.TempDir(), "r.pdf")
		if err := render(res, out, opts); err != nil {
			t.Fatal(err)
		}
		want, err := report.PreparePDF(res, opts)
		if err != nil {
			t.Fatal(err)
		}
		expected := t.TempDir()
		if err := want.WriteDir(t.Context(), expected); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(expected, "data.json"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "data.json")); err != nil || string(got) != string(data) {
			t.Errorf("command data differs from prepared data: %v", err)
		}
		if got, err := os.ReadFile(out); err != nil || string(got) != "%PDF-stub" {
			t.Errorf("command output differs from compiler output: %v", err)
		}
	}
}
